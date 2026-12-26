#include "martyrdom_tsk_bridge.h"

#if defined(MARTYRDOM_HAVE_NATIVE_BACKEND)
#include <libbde.h>
#include <nlohmann/json.hpp>
#include <openssl/sha.h>

extern "C" {
typedef intptr_t libbfio_handle_t;
typedef struct libcerror_error libcerror_error_t;
int libbfio_handle_initialize(
    libbfio_handle_t **handle, intptr_t *io_handle,
    int (*free_io_handle)(intptr_t **, libcerror_error_t **),
    int (*clone_io_handle)(intptr_t **, intptr_t *, libcerror_error_t **),
    int (*open)(intptr_t *, int, libcerror_error_t **),
    int (*close)(intptr_t *, libcerror_error_t **),
    ssize_t (*read)(intptr_t *, uint8_t *, size_t, libcerror_error_t **),
    ssize_t (*write)(intptr_t *, const uint8_t *, size_t, libcerror_error_t **),
    int64_t (*seek_offset)(intptr_t *, int64_t, int, libcerror_error_t **),
    int (*exists)(intptr_t *, libcerror_error_t **),
    int (*is_open)(intptr_t *, libcerror_error_t **),
    int (*get_size)(intptr_t *, uint64_t *, libcerror_error_t **),
    uint8_t flags, libcerror_error_t **error);
int libbfio_handle_free(libbfio_handle_t **handle, libcerror_error_t **error);
void libcerror_error_free(libcerror_error_t **error);
int libbde_volume_open_file_io_handle(libbde_volume_t *volume,
                                      libbfio_handle_t *file_io_handle,
                                      int access_flags,
                                      libbde_error_t **error);
}

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <unistd.h>

namespace {
using json = nlohmann::json;

constexpr const char *kNativeEngineVersion = "native-libbde-1.0.4";

inline uint16_t u16_le(const uint8_t *p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t u32_le(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t u64_le(const uint8_t *p) {
  return static_cast<uint64_t>(u32_le(p)) |
         (static_cast<uint64_t>(u32_le(p + 4)) << 32);
}

std::string utf16le_to_utf8(const uint8_t *data, size_t code_units) {
  std::string out;
  out.reserve(code_units);
  for (size_t i = 0; i < code_units; ++i) {
    uint32_t cp = u16_le(data + i * 2);
    if (cp == 0) break;
    if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < code_units) {
      const uint32_t low = u16_le(data + (i + 1) * 2);
      if (low >= 0xDC00 && low <= 0xDFFF) {
        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
        ++i;
      }
    }
    if (cp < 0x80) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }
  return out;
}

bool canceled(pm_tsk_is_canceled_fn fn, void *context) { return fn && fn(context) != 0; }

// ---------------------------------------------------------------------------
// Bounded read-only I/O adapter for libbde (pinned fd + fstat verification)
// ---------------------------------------------------------------------------

struct BoundedIo {
  int fd{-1};
  uint64_t base{};
  uint64_t size{};
  uint64_t offset{};
  dev_t device{};
  ino_t inode{};
  off_t source_size{};
  timespec modified{};
};

int bounded_free(intptr_t **opaque, libcerror_error_t **) {
  if (!opaque || !*opaque) return -1;
  auto *io = reinterpret_cast<BoundedIo *>(*opaque);
  if (io->fd >= 0) ::close(io->fd);
  delete io;
  *opaque = nullptr;
  return 1;
}
int bounded_clone(intptr_t **destination, intptr_t *source, libcerror_error_t **) {
  if (!destination || !source) return -1;
  const auto *original = reinterpret_cast<const BoundedIo *>(source);
  const int fd = ::dup(original->fd);
  if (fd < 0) return -1;
  auto *copy = new (std::nothrow) BoundedIo{fd, original->base, original->size, original->offset,
                                            original->device, original->inode, original->source_size,
                                            original->modified};
  if (!copy) { ::close(fd); return -1; }
  *destination = reinterpret_cast<intptr_t *>(copy);
  return 1;
}
int bounded_open(intptr_t *opaque, int access_flags, libcerror_error_t **) {
  auto *io = reinterpret_cast<BoundedIo *>(opaque);
  if (!io || (access_flags & ~1) != 0) return -1;
  io->offset = 0;
  return 1;
}
int bounded_close(intptr_t *opaque, libcerror_error_t **) { return opaque ? 0 : -1; }
ssize_t bounded_read(intptr_t *opaque, uint8_t *buffer, size_t size, libcerror_error_t **) {
  auto *io = reinterpret_cast<BoundedIo *>(opaque);
  if (!io || !buffer || io->offset > io->size) return -1;
  struct stat current{};
  if (::fstat(io->fd, &current) != 0 || current.st_dev != io->device ||
      current.st_ino != io->inode || current.st_size != io->source_size ||
      current.st_mtim.tv_sec != io->modified.tv_sec ||
      current.st_mtim.tv_nsec != io->modified.tv_nsec) return -1;
  size = std::min<uint64_t>(size, io->size - io->offset);
  const ssize_t count = ::pread(io->fd, buffer, size, static_cast<off_t>(io->base + io->offset));
  if (count > 0) io->offset += static_cast<uint64_t>(count);
  return count;
}
int64_t bounded_seek(intptr_t *opaque, int64_t offset, int whence, libcerror_error_t **) {
  auto *io = reinterpret_cast<BoundedIo *>(opaque);
  if (!io) return -1;
  __int128 target = offset;
  if (whence == SEEK_CUR) target += io->offset;
  else if (whence == SEEK_END) target += io->size;
  else if (whence != SEEK_SET) return -1;
  if (target < 0 || target > io->size) return -1;
  io->offset = static_cast<uint64_t>(target);
  return static_cast<int64_t>(io->offset);
}
int bounded_exists(intptr_t *opaque, libcerror_error_t **) { return opaque ? 1 : -1; }
int bounded_is_open(intptr_t *opaque, libcerror_error_t **) {
  auto *io = reinterpret_cast<BoundedIo *>(opaque);
  return io && io->fd >= 0 ? 1 : 0;
}
int bounded_get_size(intptr_t *opaque, uint64_t *size, libcerror_error_t **) {
  auto *io = reinterpret_cast<BoundedIo *>(opaque);
  if (!io || !size) return -1;
  *size = io->size;
  return 1;
}

class BdeCancellation {
 public:
  BdeCancellation(libbde_volume_t *volume, pm_tsk_is_canceled_fn callback,
                  void *context)
      : volume_(volume), callback_(callback), context_(context) {
    if (callback_) {
      watcher_ = std::thread([this] {
        while (!done_.load(std::memory_order_acquire)) {
          if (callback_(context_) != 0) {
            canceled_.store(true, std::memory_order_release);
            libbde_error_t *error = nullptr;
            libbde_volume_signal_abort(volume_, &error);
            if (error) libbde_error_free(&error);
            return;
          }
          std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
      });
    }
  }
  ~BdeCancellation() {
    done_.store(true, std::memory_order_release);
    if (watcher_.joinable()) watcher_.join();
  }
  bool was_canceled() const { return canceled_.load(std::memory_order_acquire); }
 private:
  libbde_volume_t *volume_;
  pm_tsk_is_canceled_fn callback_;
  void *context_;
  std::atomic<bool> done_{false};
  std::atomic<bool> canceled_{false};
  std::thread watcher_;
};

// ---------------------------------------------------------------------------
// Read-only Raw / Split-Raw Image + MBR/EBR & GPT Partition Parser
// ---------------------------------------------------------------------------

struct RawSegment {
  int fd{-1};
  uint64_t offset{};
  uint64_t size{};
};

struct RawImage {
  std::vector<RawSegment> segments;
  uint64_t total_size{};
  uint32_t sector_size{512};

  ~RawImage() {
    for (auto &seg : segments) {
      if (seg.fd >= 0) ::close(seg.fd);
    }
  }

  bool open_segments(const std::vector<std::string> &paths, uint32_t sector_hint, std::string &err) {
    if (paths.empty()) {
      err = "source has no segments";
      return false;
    }
    sector_size = (sector_hint == 512 || sector_hint == 1024 || sector_hint == 2048 || sector_hint == 4096)
                      ? sector_hint
                      : 512;
    total_size = 0;
    for (const auto &path : paths) {
      const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
      if (fd < 0) {
        err = "could not open segment read-only: " + path;
        return false;
      }
      struct stat st{};
      if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        ::close(fd);
        err = "segment is not a readable regular file: " + path;
        return false;
      }
      const uint64_t seg_size = static_cast<uint64_t>(st.st_size);
      if (seg_size > std::numeric_limits<uint64_t>::max() - total_size) {
        ::close(fd);
        err = "combined split-raw image size overflow";
        return false;
      }
      segments.push_back(RawSegment{fd, total_size, seg_size});
      total_size += seg_size;
    }
    return true;
  }

  ssize_t read_at(uint64_t offset, uint8_t *buf, size_t len) const {
    if (offset >= total_size || len == 0) return 0;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(len, total_size - offset));
    size_t done = 0;
    uint64_t cur = offset;
    while (done < want) {
      const RawSegment *seg = nullptr;
      for (const auto &s : segments) {
        if (cur >= s.offset && cur < s.offset + s.size) {
          seg = &s;
          break;
        }
      }
      if (!seg) break;
      const uint64_t local_off = cur - seg->offset;
      const size_t chunk = static_cast<size_t>(std::min<uint64_t>(want - done, seg->size - local_off));
      const ssize_t n = ::pread(seg->fd, buf + done, chunk, static_cast<off_t>(local_off));
      if (n < 0) return -1;
      if (n == 0) break;
      done += static_cast<size_t>(n);
      cur += static_cast<uint64_t>(n);
    }
    return static_cast<ssize_t>(done);
  }
};

struct VolumeRange {
  uint64_t offset{};
  uint64_t length{};
  uint32_t index{};
  bool allocated{};
  std::string description;
};

struct PartitionTable {
  std::string scheme;
  uint32_t block_size{512};
  std::vector<VolumeRange> volumes;
};

bool looks_like_volume_boot_record(const uint8_t *s0) {
  if (std::memcmp(s0 + 3, "-FVE-FS-", 8) == 0) return true;
  if (std::memcmp(s0 + 3, "NTFS    ", 8) == 0) return true;
  if (std::memcmp(s0 + 3, "EXFAT   ", 8) == 0) return true;
  if (std::memcmp(s0 + 3, "MSDOS5.0", 8) == 0) return true;
  if (std::memcmp(s0 + 3, "MSWIN4.1", 8) == 0) return true;
  if (std::memcmp(s0 + 3, "mkfs.fat", 8) == 0) return true;
  if (std::memcmp(s0 + 3, "mkdosfs ", 8) == 0) return true;
  if (std::memcmp(s0 + 54, "FAT", 3) == 0) return true;
  if (std::memcmp(s0 + 82, "FAT", 3) == 0) return true;
  return false;
}

std::string mbr_type_description(uint8_t type) {
  switch (type) {
    case 0x01: return "FAT12";
    case 0x04: case 0x06: case 0x0E: return "FAT16";
    case 0x07: return "NTFS / exFAT";
    case 0x0B: case 0x0C: return "FAT32";
    case 0x27: return "Windows Recovery";
    case 0x42: return "Dynamic Disk";
    case 0x82: return "Linux Swap";
    case 0x83: return "Linux";
    case 0x8E: return "Linux LVM";
    case 0xAF: return "HFS / APFS";
    case 0xEE: return "GPT Protective";
    case 0xEF: return "EFI System";
    default: {
      char buf[32];
      std::snprintf(buf, sizeof(buf), "MBR partition (0x%02x)", type);
      return buf;
    }
  }
}

bool try_parse_gpt(const RawImage &img, uint32_t lba_size, PartitionTable &out) {
  if (img.total_size < static_cast<uint64_t>(lba_size) * 3) return false;
  std::vector<uint8_t> hdr(lba_size);
  if (img.read_at(lba_size, hdr.data(), lba_size) != static_cast<ssize_t>(lba_size)) return false;
  if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) return false;
  const uint32_t hdr_size = u32_le(hdr.data() + 12);
  if (hdr_size < 92 || hdr_size > lba_size) return false;
  const uint64_t entries_lba = u64_le(hdr.data() + 72);
  const uint32_t num_entries = u32_le(hdr.data() + 80);
  const uint32_t entry_size = u32_le(hdr.data() + 84);
  if (entries_lba == 0 || num_entries == 0 || num_entries > 4096 || entry_size < 128 || entry_size > 4096) {
    return false;
  }
  const uint64_t table_offset = entries_lba * lba_size;
  const uint64_t table_bytes = static_cast<uint64_t>(num_entries) * entry_size;
  if (table_bytes > 16ULL * 1024 * 1024 || table_offset > img.total_size ||
      table_bytes > img.total_size - table_offset) {
    return false;
  }
  std::vector<uint8_t> table(static_cast<size_t>(table_bytes));
  if (img.read_at(table_offset, table.data(), table.size()) != static_cast<ssize_t>(table.size())) {
    return false;
  }
  out.scheme = "gpt";
  out.block_size = lba_size;
  out.volumes.clear();
  uint32_t next_index = 1;
  for (uint32_t i = 0; i < num_entries; ++i) {
    const uint8_t *e = table.data() + static_cast<size_t>(i) * entry_size;
    bool zero_guid = true;
    for (int k = 0; k < 16; ++k) {
      if (e[k] != 0) { zero_guid = false; break; }
    }
    if (zero_guid) continue;
    const uint64_t first_lba = u64_le(e + 32);
    const uint64_t last_lba = u64_le(e + 40);
    if (first_lba == 0 || last_lba < first_lba) continue;
    const uint64_t sectors = (last_lba - first_lba) + 1;
    if (first_lba > img.total_size / lba_size || sectors > (img.total_size / lba_size) - first_lba) continue;
    std::string desc = utf16le_to_utf8(e + 56, 36);
    if (desc.empty()) desc = "GPT partition";
    out.volumes.push_back(VolumeRange{
        first_lba * lba_size,
        sectors * lba_size,
        next_index++,
        true,
        std::move(desc),
    });
  }
  return !out.volumes.empty();
}

bool try_parse_mbr(const RawImage &img, PartitionTable &out) {
  if (img.total_size < 512) return false;
  uint8_t s0[512];
  if (img.read_at(0, s0, 512) != 512) return false;
  if (s0[510] != 0x55 || s0[511] != 0xAA) return false;
  if (looks_like_volume_boot_record(s0)) return false;

  const uint64_t total_sectors = img.total_size / 512;
  out.scheme = "dos";
  out.block_size = 512;
  out.volumes.clear();
  uint32_t next_index = 1;

  for (int i = 0; i < 4; ++i) {
    const uint8_t *e = s0 + 446 + i * 16;
    const uint8_t status = e[0];
    if (status != 0x00 && status != 0x80) return false;
  }

  for (int i = 0; i < 4; ++i) {
    const uint8_t *e = s0 + 446 + i * 16;
    const uint8_t type = e[4];
    const uint64_t start = u32_le(e + 8);
    const uint64_t count = u32_le(e + 12);
    if (type == 0 || start == 0 || count == 0) continue;
    if (start > total_sectors || count > total_sectors - start) continue;
    if (type == 0x05 || type == 0x0F || type == 0x85) {
      const uint64_t ext_base = start;
      uint64_t cur_ebr = ext_base;
      std::unordered_set<uint64_t> visited;
      for (int depth = 0; depth < 64 && cur_ebr < total_sectors; ++depth) {
        if (!visited.insert(cur_ebr).second) break;
        uint8_t ebr[512];
        if (img.read_at(cur_ebr * 512, ebr, 512) != 512) break;
        if (ebr[510] != 0x55 || ebr[511] != 0xAA) break;
        const uint8_t *p1 = ebr + 446;
        const uint8_t p1_type = p1[4];
        const uint64_t p1_rel = u32_le(p1 + 8);
        const uint64_t p1_cnt = u32_le(p1 + 12);
        if (p1_type != 0 && p1_rel != 0 && p1_cnt != 0 &&
            cur_ebr + p1_rel <= total_sectors && p1_cnt <= total_sectors - (cur_ebr + p1_rel)) {
          out.volumes.push_back(VolumeRange{
              (cur_ebr + p1_rel) * 512,
              p1_cnt * 512,
              next_index++,
              true,
              mbr_type_description(p1_type),
          });
        }
        const uint8_t *p2 = ebr + 446 + 16;
        const uint8_t p2_type = p2[4];
        const uint64_t p2_rel = u32_le(p2 + 8);
        if (p2_type == 0 || p2_rel == 0) break;
        cur_ebr = ext_base + p2_rel;
      }
      continue;
    }
    out.volumes.push_back(VolumeRange{
        start * 512,
        count * 512,
        next_index++,
        true,
        mbr_type_description(type),
    });
  }
  return !out.volumes.empty();
}

bool discover_partitions(const RawImage &img, PartitionTable &out) {
  if (try_parse_gpt(img, img.sector_size, out)) return true;
  if (img.sector_size != 512 && try_parse_gpt(img, 512, out)) return true;
  if (img.sector_size != 4096 && try_parse_gpt(img, 4096, out)) return true;
  if (try_parse_mbr(img, out)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Native Read-Only Filesystems on Decrypted BitLocker Random-Access Stream
// Supports NTFS (resident, non-resident, sparse, LZNT1, $ATTRIBUTE_LIST),
// FAT12/FAT16/FAT32 (LFN + 8.3 + deleted), and exFAT.
// ---------------------------------------------------------------------------

struct DecryptedStream {
  libbde_volume_t *volume{};
  uint64_t size{};

  ssize_t read_at(uint64_t offset, uint8_t *buf, size_t len) const {
    if (!volume || offset >= size || len == 0) return 0;
    const size_t bounded = static_cast<size_t>(std::min<uint64_t>(len, size - offset));
    libbde_error_t *error = nullptr;
    const ssize_t count = libbde_volume_read_buffer_at_offset(
        volume, buf, bounded, static_cast<off64_t>(offset), &error);
    if (error) libbde_error_free(&error);
    return count;
  }

  bool read_exact(uint64_t offset, uint8_t *buf, size_t len) const {
    size_t done = 0;
    while (done < len) {
      const ssize_t n = read_at(offset + done, buf + done, len - done);
      if (n <= 0) return false;
      done += static_cast<size_t>(n);
    }
    return true;
  }
};

struct FsEntry {
  uint64_t inode{};
  std::string name;
  std::string entry_type;  // "file", "directory", "symlink", "special", "unknown"
  uint64_t size{};
  bool deleted{};
};

class NativeFs {
 public:
  virtual ~NativeFs() = default;
  virtual const char *fs_type() const = 0;
  virtual uint32_t block_size() const = 0;
  virtual uint64_t root_inode() const = 0;
  virtual bool enumerate(uint64_t parent_inode, bool include_deleted,
                         pm_tsk_is_canceled_fn is_canceled, void *ctx,
                         std::vector<FsEntry> &out, std::string &err) = 0;
  virtual ssize_t read_file(uint64_t inode, uint64_t offset, uint8_t *buf, size_t len,
                            std::string &err) = 0;
};

// ---------------- NTFS ----------------

struct NtfsRun {
  uint64_t vcn_start{};
  uint64_t clusters{};
  int64_t lcn{-1};  // -1 = sparse
};

bool apply_usa_fixup(uint8_t *buf, size_t buf_len, uint32_t sector_size) {
  if (buf_len < 48 || sector_size < 512) return false;
  const uint16_t usa_off = u16_le(buf + 4);
  const uint16_t usa_cnt = u16_le(buf + 6);
  if (usa_cnt < 2) return false;
  if (static_cast<size_t>(usa_off) + static_cast<size_t>(usa_cnt) * 2 > buf_len) return false;
  const uint16_t usn = u16_le(buf + usa_off);
  for (uint16_t i = 1; i < usa_cnt; ++i) {
    const size_t end_off = static_cast<size_t>(i) * sector_size;
    if (end_off > buf_len || end_off < 2) break;
    if (u16_le(buf + end_off - 2) != usn) return false;
    buf[end_off - 2] = buf[usa_off + i * 2];
    buf[end_off - 1] = buf[usa_off + i * 2 + 1];
  }
  return true;
}

bool parse_ntfs_runs(const uint8_t *p, const uint8_t *end, uint64_t start_vcn,
                     std::vector<NtfsRun> &runs) {
  int64_t cur_lcn = 0;
  uint64_t cur_vcn = start_vcn;
  while (p < end && *p != 0) {
    const uint8_t hdr = *p++;
    const uint8_t len_sz = hdr & 0x0F;
    const uint8_t off_sz = hdr >> 4;
    if (len_sz == 0 || len_sz > 8 || off_sz > 8) return false;
    if (p + len_sz + off_sz > end) return false;
    uint64_t run_len = 0;
    for (uint8_t i = 0; i < len_sz; ++i) {
      run_len |= static_cast<uint64_t>(p[i]) << (i * 8);
    }
    p += len_sz;
    int64_t lcn = -1;
    if (off_sz > 0) {
      uint64_t raw = 0;
      for (uint8_t i = 0; i < off_sz; ++i) {
        raw |= static_cast<uint64_t>(p[i]) << (i * 8);
      }
      if (off_sz < 8 && (p[off_sz - 1] & 0x80)) {
        raw |= (~0ULL) << (off_sz * 8);
      }
      const int64_t delta = static_cast<int64_t>(raw);
      cur_lcn += delta;
      if (cur_lcn < 0) return false;
      lcn = cur_lcn;
      p += off_sz;
    }
    if (run_len == 0) continue;
    runs.push_back(NtfsRun{cur_vcn, run_len, lcn});
    cur_vcn += run_len;
  }
  return true;
}

bool decompress_lznt1_unit(const uint8_t *src, size_t src_len,
                           std::vector<uint8_t> &dst, size_t expected_max) {
  dst.clear();
  dst.reserve(expected_max);
  size_t pos = 0;
  while (pos + 2 <= src_len && dst.size() < expected_max) {
    const uint16_t hdr = u16_le(src + pos);
    pos += 2;
    if (hdr == 0) break;
    const size_t chunk_len = (hdr & 0x0FFF) + 1;
    const bool compressed = (hdr & 0x8000) != 0;
    if (pos + chunk_len > src_len) return false;
    const size_t chunk_end = pos + chunk_len;
    const size_t out_chunk_start = dst.size();
    if (!compressed) {
      dst.insert(dst.end(), src + pos, src + chunk_end);
      pos = chunk_end;
      continue;
    }
    while (pos < chunk_end && dst.size() < expected_max) {
      const uint8_t flags = src[pos++];
      for (int bit = 0; bit < 8 && pos < chunk_end && dst.size() < expected_max; ++bit) {
        if ((flags & (1u << bit)) == 0) {
          dst.push_back(src[pos++]);
        } else {
          if (pos + 2 > chunk_end) return false;
          const uint16_t token = u16_le(src + pos);
          pos += 2;
          const size_t produced = dst.size() - out_chunk_start;
          if (produced == 0) return false;
          unsigned length_bits = 12;
          for (size_t i = produced - 1; i >= 0x10; i >>= 1) {
            if (length_bits > 4) --length_bits;
          }
          const uint16_t len_mask = static_cast<uint16_t>((1u << length_bits) - 1);
          const size_t copy_len = (token & len_mask) + 3;
          const size_t copy_dist = (token >> length_bits) + 1;
          if (copy_dist > produced) return false;
          for (size_t k = 0; k < copy_len && dst.size() < expected_max; ++k) {
            dst.push_back(dst[dst.size() - copy_dist]);
          }
        }
      }
    }
    pos = chunk_end;
  }
  return true;
}

struct NtfsDataAttr {
  bool found{};
  bool non_resident{};
  uint64_t size{};
  uint16_t compression_unit{};
  std::vector<uint8_t> resident;
  std::vector<NtfsRun> runs;
};

class NtfsReader final : public NativeFs {
 public:
  explicit NtfsReader(DecryptedStream stream) : stream_(stream) {}

  bool init() {
    if (stream_.size < 512) return false;
    uint8_t boot[512];
    if (!stream_.read_exact(0, boot, 512)) return false;
    if (std::memcmp(boot + 3, "NTFS    ", 8) != 0) return false;

    bytes_per_sector_ = u16_le(boot + 11);
    if (bytes_per_sector_ != 512 && bytes_per_sector_ != 1024 &&
        bytes_per_sector_ != 2048 && bytes_per_sector_ != 4096) {
      return false;
    }
    const uint8_t spc_raw = boot[13];
    uint32_t spc = 0;
    if (spc_raw > 0 && spc_raw <= 128 && (spc_raw & (spc_raw - 1)) == 0) {
      spc = spc_raw;
    } else if (spc_raw >= 240) {
      spc = 1u << (256u - spc_raw);
    } else {
      return false;
    }
    cluster_size_ = static_cast<uint64_t>(bytes_per_sector_) * spc;
    if (cluster_size_ == 0 || cluster_size_ > 2ULL * 1024 * 1024) return false;

    const int8_t raw_rec = static_cast<int8_t>(boot[64]);
    mft_record_size_ = raw_rec < 0 ? (1u << (-raw_rec))
                                   : static_cast<uint32_t>(raw_rec) * static_cast<uint32_t>(cluster_size_);
    if (mft_record_size_ < 256 || mft_record_size_ > 65536) return false;

    const int8_t raw_idx = static_cast<int8_t>(boot[68]);
    index_block_size_ = raw_idx < 0 ? (1u << (-raw_idx))
                                    : static_cast<uint32_t>(raw_idx) * static_cast<uint32_t>(cluster_size_);
    if (index_block_size_ < 512 || index_block_size_ > 65536) index_block_size_ = 4096;

    mft_lcn_ = u64_le(boot + 48);
    if (mft_lcn_ == 0 || mft_lcn_ > stream_.size / cluster_size_) return false;

    // Bootstrap $MFT (record 0) directly from mft_lcn_
    std::vector<uint8_t> mft0(mft_record_size_);
    if (!stream_.read_exact(mft_lcn_ * cluster_size_, mft0.data(), mft_record_size_)) return false;
    if (std::memcmp(mft0.data(), "FILE", 4) != 0) return false;
    if (!apply_usa_fixup(mft0.data(), mft0.size(), bytes_per_sector_)) return false;

    // Initial temporary single-record map so attribute list resolution can read early records
    mft_runs_.push_back(NtfsRun{0, 1, static_cast<int64_t>(mft_lcn_)});
    mft_size_ = mft_record_size_;

    NtfsDataAttr mft_data;
    if (!extract_attr_data_from_record(mft0, 0x80, "", mft_data) || !mft_data.non_resident ||
        mft_data.runs.empty()) {
      return false;
    }
    mft_runs_ = std::move(mft_data.runs);
    mft_size_ = mft_data.size;

    // If $MFT itself has an $ATTRIBUTE_LIST, re-collect full $DATA runs
    NtfsDataAttr full_mft;
    if (collect_data_attr(0, 0x80, "", full_mft) && full_mft.non_resident && !full_mft.runs.empty()) {
      mft_runs_ = std::move(full_mft.runs);
      mft_size_ = full_mft.size;
    }
    return true;
  }

  const char *fs_type() const override { return "ntfs"; }
  uint32_t block_size() const override { return static_cast<uint32_t>(cluster_size_); }
  uint64_t root_inode() const override { return 5; }

  bool enumerate(uint64_t parent_inode, bool include_deleted,
                 pm_tsk_is_canceled_fn is_canceled, void *ctx,
                 std::vector<FsEntry> &out, std::string &err) override {
    out.clear();
    std::vector<uint8_t> rec;
    if (!read_mft_record(parent_inode, rec)) {
      err = "could not read parent directory MFT record";
      return false;
    }

    struct Candidate {
      uint64_t inode{};
      std::string name;
      uint8_t ns{255};
      bool is_dir{};
      uint64_t fn_size{};
      bool deleted{};
    };
    std::unordered_map<uint64_t, Candidate> by_inode;

    auto accept_fn = [&](uint64_t ref_inode, const uint8_t *fn, size_t fn_len, bool is_deleted) {
      if (fn_len < 66) return;
      const uint64_t fn_parent = u64_le(fn) & 0x0000FFFFFFFFFFFFULL;
      if (fn_parent != parent_inode) return;
      const uint8_t name_len = fn[64];
      const uint8_t name_ns = fn[65];
      if (66 + static_cast<size_t>(name_len) * 2 > fn_len) return;
      std::string name = utf16le_to_utf8(fn + 66, name_len);
      if (name.empty() || name == "." || name == "..") return;
      const uint32_t flags = u32_le(fn + 56);
      const bool is_dir = (flags & 0x10000000u) != 0;
      const uint64_t real_size = u64_le(fn + 48);

      auto it = by_inode.find(ref_inode);
      if (it == by_inode.end()) {
        by_inode.emplace(ref_inode, Candidate{ref_inode, std::move(name), name_ns, is_dir, real_size, is_deleted});
      } else {
        // Prefer Win32 (1) / Win32&DOS (3) / POSIX (0) over DOS-only (2), and live over deleted.
        const bool old_is_dos = (it->second.ns == 2);
        const bool new_is_dos = (name_ns == 2);
        if ((it->second.deleted && !is_deleted) || (old_is_dos && !new_is_dos)) {
          it->second.name = std::move(name);
          it->second.ns = name_ns;
          it->second.is_dir = is_dir;
          it->second.fn_size = real_size;
          it->second.deleted = is_deleted;
        }
      }
    };

    auto walk_index_entries = [&](const uint8_t *base, size_t avail, size_t first_off, size_t used_len) {
      size_t pos = first_off;
      const size_t limit = std::min(avail, used_len);
      while (pos + 16 <= limit) {
        const uint8_t *entry = base + pos;
        const uint64_t ref = u64_le(entry) & 0x0000FFFFFFFFFFFFULL;
        const uint16_t entry_len = u16_le(entry + 8);
        const uint16_t key_len = u16_le(entry + 10);
        const uint32_t eflags = u32_le(entry + 12);
        if (entry_len < 16 || pos + entry_len > limit) break;
        if (eflags & 0x02) break;  // Last entry marker
        if (16 + key_len <= entry_len && key_len >= 66) {
          accept_fn(ref, entry + 16, key_len, false);
        }
        pos += entry_len;
      }
    };

    // 1. Parse $INDEX_ROOT (0x90) named "$I30"
    NtfsDataAttr idx_root;
    if (collect_data_attr(parent_inode, 0x90, "$I30", idx_root) && !idx_root.non_resident &&
        idx_root.resident.size() >= 32) {
      const uint8_t *p = idx_root.resident.data();
      const uint32_t entries_off = u32_le(p + 16);
      const uint32_t entries_len = u32_le(p + 20);
      if (16 + entries_off <= idx_root.resident.size()) {
        walk_index_entries(p + 16, idx_root.resident.size() - 16, entries_off, entries_len);
      }
    }

    // 2. Parse $INDEX_ALLOCATION (0xA0) named "$I30"
    NtfsDataAttr idx_alloc;
    if (collect_data_attr(parent_inode, 0xA0, "$I30", idx_alloc) && idx_alloc.non_resident &&
        idx_alloc.size > 0) {
      const uint64_t blocks = idx_alloc.size / index_block_size_;
      const uint64_t max_blocks = std::min<uint64_t>(blocks, 65536);
      std::vector<uint8_t> blk(index_block_size_);
      for (uint64_t b = 0; b < max_blocks; ++b) {
        if ((b & 63) == 0 && canceled(is_canceled, ctx)) {
          err = "operation canceled";
          return false;
        }
        const ssize_t n = read_attr_bytes(idx_alloc, b * index_block_size_, blk.data(), blk.size());
        if (n != static_cast<ssize_t>(blk.size())) break;
        if (std::memcmp(blk.data(), "INDX", 4) != 0) continue;
        if (!apply_usa_fixup(blk.data(), blk.size(), bytes_per_sector_)) continue;
        const uint32_t entries_off = u32_le(blk.data() + 24);
        const uint32_t entries_len = u32_le(blk.data() + 28);
        if (24 + entries_off <= blk.size()) {
          walk_index_entries(blk.data() + 24, blk.size() - 24, entries_off, entries_len);
        }
      }
    }

    // 3. If include_deleted is requested, scan deleted MFT records (bounded) for matching parent_inode
    if (include_deleted) {
      const uint64_t total_records = std::min<uint64_t>(mft_size_ / mft_record_size_, 65536);
      std::vector<uint8_t> mrec;
      for (uint64_t r = 0; r < total_records; ++r) {
        if ((r & 255) == 0 && canceled(is_canceled, ctx)) {
          err = "operation canceled";
          return false;
        }
        if (by_inode.count(r)) continue;
        if (!read_mft_record(r, mrec)) continue;
        const uint16_t rec_flags = u16_le(mrec.data() + 22);
        if (rec_flags & 0x0001) continue;  // allocated (already indexed via $I30)
        // Walk resident $FILE_NAME (0x30) attributes
        size_t aoff = u16_le(mrec.data() + 20);
        while (aoff + 16 <= mrec.size()) {
          const uint32_t atype = u32_le(mrec.data() + aoff);
          if (atype == 0xFFFFFFFFu) break;
          const uint32_t alen = u32_le(mrec.data() + aoff + 4);
          if (alen < 16 || aoff + alen > mrec.size()) break;
          if (atype == 0x30 && mrec[aoff + 8] == 0) {
            const uint32_t vlen = u32_le(mrec.data() + aoff + 16);
            const uint16_t voff = u16_le(mrec.data() + aoff + 20);
            if (voff + vlen <= alen) {
              accept_fn(r, mrec.data() + aoff + voff, vlen, true);
            }
          }
          aoff += alen;
        }
      }
    }

    // Build sorted output and refine sizes from child MFT record $DATA when available
    out.reserve(by_inode.size());
    for (auto &kv : by_inode) {
      const auto &c = kv.second;
      if (!include_deleted && c.deleted) continue;
      uint64_t file_size = c.fn_size;
      bool is_dir = c.is_dir;
      std::vector<uint8_t> child_rec;
      if (read_mft_record(c.inode, child_rec)) {
        const uint16_t rflags = u16_le(child_rec.data() + 22);
        is_dir = (rflags & 0x0002) != 0 || c.is_dir;
        if (!is_dir) {
          NtfsDataAttr data;
          if (collect_data_attr(c.inode, 0x80, "", data)) {
            file_size = data.size;
          }
        }
      }
      out.push_back(FsEntry{
          c.inode,
          c.name,
          is_dir ? "directory" : "file",
          is_dir ? 0 : file_size,
          c.deleted,
      });
    }
    std::sort(out.begin(), out.end(), [](const FsEntry &a, const FsEntry &b) {
      if (a.name != b.name) return a.name < b.name;
      return a.inode < b.inode;
    });
    return true;
  }

  ssize_t read_file(uint64_t inode, uint64_t offset, uint8_t *buf, size_t len,
                    std::string &err) override {
    NtfsDataAttr data;
    if (!collect_data_attr(inode, 0x80, "", data)) {
      err = "unnamed $DATA attribute not found for inode";
      return -1;
    }
    if (offset >= data.size || len == 0) return 0;
    const size_t bounded = static_cast<size_t>(std::min<uint64_t>(len, data.size - offset));
    return read_attr_bytes(data, offset, buf, bounded);
  }

 private:
  bool read_mft_record(uint64_t inode, std::vector<uint8_t> &rec) const {
    const uint64_t byte_off = inode * mft_record_size_;
    if (byte_off + mft_record_size_ > mft_size_) return false;
    rec.resize(mft_record_size_);
    NtfsDataAttr mft_view;
    mft_view.found = true;
    mft_view.non_resident = true;
    mft_view.size = mft_size_;
    mft_view.runs = mft_runs_;
    if (read_attr_bytes(mft_view, byte_off, rec.data(), mft_record_size_) !=
        static_cast<ssize_t>(mft_record_size_)) {
      return false;
    }
    if (std::memcmp(rec.data(), "FILE", 4) != 0) return false;
    return apply_usa_fixup(rec.data(), rec.size(), bytes_per_sector_);
  }

  bool attr_name_matches(const uint8_t *attr, uint32_t alen, const std::string &want) const {
    const uint8_t nlen = attr[9];
    const uint16_t noff = u16_le(attr + 10);
    if (nlen == 0) return want.empty();
    if (static_cast<size_t>(noff) + static_cast<size_t>(nlen) * 2 > alen) return false;
    return utf16le_to_utf8(attr + noff, nlen) == want;
  }

  bool extract_attr_data_from_record(const std::vector<uint8_t> &rec, uint32_t target_type,
                                     const std::string &target_name, NtfsDataAttr &out) const {
    size_t aoff = u16_le(rec.data() + 20);
    while (aoff + 16 <= rec.size()) {
      const uint32_t atype = u32_le(rec.data() + aoff);
      if (atype == 0xFFFFFFFFu) break;
      const uint32_t alen = u32_le(rec.data() + aoff + 4);
      if (alen < 16 || aoff + alen > rec.size()) break;
      const uint8_t *attr = rec.data() + aoff;
      if (atype == target_type && attr_name_matches(attr, alen, target_name)) {
        const bool non_res = attr[8] != 0;
        if (!non_res) {
          if (alen < 24) return false;
          const uint32_t vlen = u32_le(attr + 16);
          const uint16_t voff = u16_le(attr + 20);
          if (static_cast<size_t>(voff) + vlen > alen) return false;
          out.found = true;
          out.non_resident = false;
          out.size = vlen;
          out.resident.assign(attr + voff, attr + voff + vlen);
          return true;
        }
        if (alen < 64) return false;
        const uint64_t start_vcn = u64_le(attr + 16);
        const uint16_t run_off = u16_le(attr + 32);
        const uint16_t comp_unit = u16_le(attr + 34);
        const uint16_t flags = u16_le(attr + 12);
        if (run_off >= alen) return false;
        if (!out.found) {
          out.found = true;
          out.non_resident = true;
          out.size = u64_le(attr + 48);
          out.compression_unit = (flags & 0x0001) ? comp_unit : 0;
        } else if (start_vcn == 0) {
          out.size = u64_le(attr + 48);
        }
        parse_ntfs_runs(attr + run_off, attr + alen, start_vcn, out.runs);
      }
      aoff += alen;
    }
    return out.found;
  }

  bool collect_data_attr(uint64_t inode, uint32_t target_type, const std::string &target_name,
                         NtfsDataAttr &out) const {
    out = NtfsDataAttr{};
    std::vector<uint8_t> base_rec;
    if (!read_mft_record(inode, base_rec)) return false;

    // First check base record directly
    extract_attr_data_from_record(base_rec, target_type, target_name, out);

    // Check for $ATTRIBUTE_LIST (0x20)
    NtfsDataAttr attr_list;
    if (extract_attr_data_from_record(base_rec, 0x20, "", attr_list)) {
      std::vector<uint8_t> list_bytes;
      if (!attr_list.non_resident) {
        list_bytes = std::move(attr_list.resident);
      } else if (attr_list.size <= 1024 * 1024) {
        list_bytes.resize(static_cast<size_t>(attr_list.size));
        if (read_attr_bytes(attr_list, 0, list_bytes.data(), list_bytes.size()) !=
            static_cast<ssize_t>(list_bytes.size())) {
          list_bytes.clear();
        }
      }
      std::set<uint64_t> ext_inodes;
      size_t pos = 0;
      while (pos + 26 <= list_bytes.size()) {
        const uint8_t *e = list_bytes.data() + pos;
        const uint32_t etype = u32_le(e);
        const uint16_t elen = u16_le(e + 4);
        if (elen < 26 || pos + elen > list_bytes.size()) break;
        const uint8_t nlen = e[6];
        const uint8_t noff = e[7];
        const uint64_t ref_inode = u64_le(e + 16) & 0x0000FFFFFFFFFFFFULL;
        bool name_ok = (nlen == 0 && target_name.empty());
        if (nlen > 0 && static_cast<size_t>(noff) + static_cast<size_t>(nlen) * 2 <= elen) {
          name_ok = (utf16le_to_utf8(e + noff, nlen) == target_name);
        }
        if (etype == target_type && name_ok && ref_inode != inode) {
          ext_inodes.insert(ref_inode);
        }
        pos += elen;
      }
      size_t visited = 0;
      for (uint64_t ext : ext_inodes) {
        if (++visited > 256) break;
        std::vector<uint8_t> ext_rec;
        if (read_mft_record(ext, ext_rec)) {
          extract_attr_data_from_record(ext_rec, target_type, target_name, out);
        }
      }
    }

    if (out.non_resident && out.runs.size() > 1) {
      std::sort(out.runs.begin(), out.runs.end(),
                [](const NtfsRun &a, const NtfsRun &b) { return a.vcn_start < b.vcn_start; });
    }
    return out.found;
  }

  ssize_t read_attr_bytes(const NtfsDataAttr &attr, uint64_t offset, uint8_t *buf, size_t len) const {
    if (offset >= attr.size || len == 0) return 0;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(len, attr.size - offset));
    if (!attr.non_resident) {
      if (offset >= attr.resident.size()) return 0;
      const size_t avail = static_cast<size_t>(std::min<uint64_t>(want, attr.resident.size() - offset));
      std::memcpy(buf, attr.resident.data() + offset, avail);
      return static_cast<ssize_t>(avail);
    }

    // Compressed NTFS stream (LZNT1)
    if (attr.compression_unit > 0 && attr.compression_unit <= 6) {
      const uint64_t cu_clusters = 1ULL << attr.compression_unit;
      const uint64_t cu_bytes = cu_clusters * cluster_size_;
      size_t done = 0;
      while (done < want) {
        const uint64_t cur = offset + done;
        const uint64_t unit_idx = cur / cu_bytes;
        const uint64_t unit_vcn_start = unit_idx * cu_clusters;
        const uint64_t unit_vcn_end = unit_vcn_start + cu_clusters;
        const size_t in_unit_off = static_cast<size_t>(cur % cu_bytes);
        const size_t take = static_cast<size_t>(std::min<uint64_t>(want - done, cu_bytes - in_unit_off));

        // Gather runs overlapping [unit_vcn_start, unit_vcn_end)
        uint64_t allocated_clusters = 0;
        std::vector<uint8_t> raw_unit;
        for (const auto &run : attr.runs) {
          const uint64_t r_end = run.vcn_start + run.clusters;
          if (r_end <= unit_vcn_start || run.vcn_start >= unit_vcn_end) continue;
          const uint64_t ov_start = std::max(run.vcn_start, unit_vcn_start);
          const uint64_t ov_end = std::min(r_end, unit_vcn_end);
          const uint64_t ov_cnt = ov_end - ov_start;
          if (run.lcn >= 0) {
            const size_t prev = raw_unit.size();
            raw_unit.resize(prev + static_cast<size_t>(ov_cnt * cluster_size_));
            const uint64_t disk_off = (static_cast<uint64_t>(run.lcn) + (ov_start - run.vcn_start)) * cluster_size_;
            if (!stream_.read_exact(disk_off, raw_unit.data() + prev, static_cast<size_t>(ov_cnt * cluster_size_))) {
              return -1;
            }
            allocated_clusters += ov_cnt;
          }
        }
        if (allocated_clusters == 0) {
          std::memset(buf + done, 0, take);
        } else if (allocated_clusters == cu_clusters) {
          std::memcpy(buf + done, raw_unit.data() + in_unit_off, take);
        } else {
          std::vector<uint8_t> decompressed;
          if (!decompress_lznt1_unit(raw_unit.data(), raw_unit.size(), decompressed, static_cast<size_t>(cu_bytes))) {
            return -1;
          }
          if (decompressed.size() < cu_bytes) decompressed.resize(static_cast<size_t>(cu_bytes), 0);
          std::memcpy(buf + done, decompressed.data() + in_unit_off, take);
        }
        done += take;
      }
      return static_cast<ssize_t>(done);
    }

    // Uncompressed / sparse non-resident runs
    size_t done = 0;
    while (done < want) {
      const uint64_t cur = offset + done;
      const uint64_t vcn = cur / cluster_size_;
      const uint64_t in_cluster = cur % cluster_size_;
      const NtfsRun *matched = nullptr;
      for (const auto &r : attr.runs) {
        if (vcn >= r.vcn_start && vcn < r.vcn_start + r.clusters) {
          matched = &r;
          break;
        }
      }
      if (!matched) {
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(want - done, cluster_size_ - in_cluster));
        std::memset(buf + done, 0, chunk);
        done += chunk;
        continue;
      }
      const uint64_t rem_clusters = (matched->vcn_start + matched->clusters) - vcn;
      const uint64_t run_rem_bytes = rem_clusters * cluster_size_ - in_cluster;
      const size_t chunk = static_cast<size_t>(std::min<uint64_t>(want - done, run_rem_bytes));
      if (matched->lcn < 0) {
        std::memset(buf + done, 0, chunk);
      } else {
        const uint64_t disk_off = (static_cast<uint64_t>(matched->lcn) + (vcn - matched->vcn_start)) * cluster_size_ + in_cluster;
        if (!stream_.read_exact(disk_off, buf + done, chunk)) return -1;
      }
      done += chunk;
    }
    return static_cast<ssize_t>(done);
  }

  DecryptedStream stream_;
  uint16_t bytes_per_sector_{512};
  uint64_t cluster_size_{4096};
  uint32_t mft_record_size_{1024};
  uint32_t index_block_size_{4096};
  uint64_t mft_lcn_{};
  uint64_t mft_size_{};
  std::vector<NtfsRun> mft_runs_;
};

// ---------------- FAT12 / FAT16 / FAT32 ----------------

class FatReader final : public NativeFs {
 public:
  explicit FatReader(DecryptedStream stream) : stream_(stream) {}

  bool init() {
    if (stream_.size < 512) return false;
    uint8_t b[512];
    if (!stream_.read_exact(0, b, 512)) return false;
    if (b[510] != 0x55 || b[511] != 0xAA) return false;
    if (std::memcmp(b + 3, "NTFS    ", 8) == 0 || std::memcmp(b + 3, "EXFAT   ", 8) == 0) return false;

    bps_ = u16_le(b + 11);
    spc_ = b[13];
    reserved_ = u16_le(b + 14);
    num_fats_ = b[16];
    root_entries_ = u16_le(b + 17);
    const uint32_t tot16 = u16_le(b + 19);
    const uint32_t tot32 = u32_le(b + 32);
    const uint32_t fsz16 = u16_le(b + 22);
    const uint32_t fsz32 = u32_le(b + 36);
    if ((bps_ != 512 && bps_ != 1024 && bps_ != 2048 && bps_ != 4096) ||
        spc_ == 0 || (spc_ & (spc_ - 1)) != 0 || reserved_ == 0 || num_fats_ == 0 || num_fats_ > 4) {
      return false;
    }
    const uint64_t total_sectors = tot16 != 0 ? tot16 : tot32;
    fat_size_sectors_ = fsz16 != 0 ? fsz16 : fsz32;
    if (total_sectors == 0 || fat_size_sectors_ == 0) return false;
    const uint64_t root_dir_sectors = ((static_cast<uint64_t>(root_entries_) * 32) + (bps_ - 1)) / bps_;
    const uint64_t first_data_sector = reserved_ + static_cast<uint64_t>(num_fats_) * fat_size_sectors_ + root_dir_sectors;
    if (first_data_sector >= total_sectors) return false;
    const uint64_t data_sectors = total_sectors - first_data_sector;
    cluster_count_ = data_sectors / spc_;
    if (cluster_count_ < 16) return false;

    fat_offset_ = static_cast<uint64_t>(reserved_) * bps_;
    root_dir_offset_ = (reserved_ + static_cast<uint64_t>(num_fats_) * fat_size_sectors_) * bps_;
    root_dir_bytes_ = root_dir_sectors * bps_;
    data_offset_ = first_data_sector * bps_;
    cluster_size_ = static_cast<uint64_t>(bps_) * spc_;

    if (cluster_count_ < 4085) {
      bits_ = 12;
      type_name_ = "fat12";
    } else if (cluster_count_ < 65525) {
      bits_ = 16;
      type_name_ = "fat16";
    } else {
      bits_ = 32;
      type_name_ = "fat32";
      root_cluster_ = u32_le(b + 44);
      if (root_cluster_ < 2) return false;
    }
    if (data_offset_ >= stream_.size) return false;
    return true;
  }

  const char *fs_type() const override { return type_name_; }
  uint32_t block_size() const override { return static_cast<uint32_t>(cluster_size_); }
  uint64_t root_inode() const override { return 1; }

  bool enumerate(uint64_t parent_inode, bool include_deleted,
                 pm_tsk_is_canceled_fn is_canceled, void *ctx,
                 std::vector<FsEntry> &out, std::string &err) override {
    out.clear();
    std::vector<uint8_t> dir_bytes;
    std::vector<uint64_t> chunk_offsets;

    if (parent_inode == 1) {
      if (bits_ == 32) {
        if (!read_cluster_chain(root_cluster_, dir_bytes, chunk_offsets, 16ULL * 1024 * 1024)) {
          err = "could not read FAT32 root directory";
          return false;
        }
      } else {
        dir_bytes.resize(static_cast<size_t>(root_dir_bytes_));
        if (!stream_.read_exact(root_dir_offset_, dir_bytes.data(), dir_bytes.size())) {
          err = "could not read FAT root directory";
          return false;
        }
        chunk_offsets.push_back(root_dir_offset_);
      }
    } else {
      auto it = entries_.find(parent_inode);
      if (it == entries_.end() || !it->second.is_dir) {
        err = "unknown FAT directory inode";
        return false;
      }
      if (it->second.first_cluster >= 2) {
        if (!read_cluster_chain(it->second.first_cluster, dir_bytes, chunk_offsets, 16ULL * 1024 * 1024)) {
          err = "could not read FAT subdirectory";
          return false;
        }
      }
    }

    auto disk_offset_for = [&](size_t pos) -> uint64_t {
      if (bits_ != 32 && parent_inode == 1) return root_dir_offset_ + pos;
      const size_t idx = pos / static_cast<size_t>(cluster_size_);
      const size_t rem = pos % static_cast<size_t>(cluster_size_);
      if (idx < chunk_offsets.size()) return chunk_offsets[idx] + rem;
      return pos;
    };

    std::vector<std::string> lfn_parts;
    for (size_t pos = 0; pos + 32 <= dir_bytes.size(); pos += 32) {
      if (((pos / 32) & 255) == 0 && canceled(is_canceled, ctx)) {
        err = "operation canceled";
        return false;
      }
      const uint8_t *e = dir_bytes.data() + pos;
      if (e[0] == 0x00) break;
      const uint8_t attr = e[11];
      if (attr == 0x0F) {
        // LFN entry (13 UTF-16LE chars spread across offsets 1, 14, 28)
        uint8_t raw[26];
        std::memcpy(raw, e + 1, 10);
        std::memcpy(raw + 10, e + 14, 12);
        std::memcpy(raw + 22, e + 28, 4);
        std::string part;
        for (int k = 0; k < 13; ++k) {
          const uint16_t ch = u16_le(raw + k * 2);
          if (ch == 0x0000 || ch == 0xFFFF) break;
          uint8_t pair[2] = {raw[k * 2], raw[k * 2 + 1]};
          part += utf16le_to_utf8(pair, 1);
        }
        lfn_parts.push_back(std::move(part));
        continue;
      }
      const bool deleted = (e[0] == 0xE5);
      if (attr & 0x08) { lfn_parts.clear(); continue; }  // Volume label
      std::string name;
      if (!lfn_parts.empty()) {
        for (auto it = lfn_parts.rbegin(); it != lfn_parts.rend(); ++it) name += *it;
        lfn_parts.clear();
      } else {
        std::string base(reinterpret_cast<const char *>(e), 8);
        if (deleted) base[0] = '_';
        while (!base.empty() && base.back() == ' ') base.pop_back();
        std::string ext(reinterpret_cast<const char *>(e + 8), 3);
        while (!ext.empty() && ext.back() == ' ') ext.pop_back();
        name = ext.empty() ? base : (base + "." + ext);
      }
      if (name.empty() || name == "." || name == "..") continue;
      if (deleted && !include_deleted) continue;

      const uint32_t hi = bits_ == 32 ? u16_le(e + 20) : 0;
      const uint32_t lo = u16_le(e + 26);
      const uint32_t cluster = (hi << 16) | lo;
      const uint32_t fsize = u32_le(e + 28);
      const bool is_dir = (attr & 0x10) != 0;
      const uint64_t inode = (disk_offset_for(pos) / 32) + 2;
      entries_[inode] = FatMeta{cluster, fsize, is_dir};
      out.push_back(FsEntry{inode, std::move(name), is_dir ? "directory" : "file", is_dir ? 0 : fsize, deleted});
    }
    return true;
  }

  ssize_t read_file(uint64_t inode, uint64_t offset, uint8_t *buf, size_t len,
                    std::string &err) override {
    auto it = entries_.find(inode);
    if (it == entries_.end() || it->second.is_dir) {
      err = "unknown FAT file inode";
      return -1;
    }
    const auto &meta = it->second;
    if (offset >= meta.size || len == 0) return 0;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(len, meta.size - offset));
    if (meta.first_cluster < 2) {
      std::memset(buf, 0, want);
      return static_cast<ssize_t>(want);
    }

    // Walk FAT chain to offset
    uint32_t cur = meta.first_cluster;
    uint64_t skip_clusters = offset / cluster_size_;
    uint64_t in_cluster = offset % cluster_size_;
    size_t hops = 0;
    while (skip_clusters > 0 && cur >= 2 && cur < cluster_count_ + 2 && ++hops < 1048576) {
      cur = next_cluster(cur);
      --skip_clusters;
    }
    size_t done = 0;
    while (done < want && cur >= 2 && cur < cluster_count_ + 2 && ++hops < 1048576) {
      const size_t chunk = static_cast<size_t>(std::min<uint64_t>(want - done, cluster_size_ - in_cluster));
      const uint64_t disk_off = data_offset_ + static_cast<uint64_t>(cur - 2) * cluster_size_ + in_cluster;
      if (!stream_.read_exact(disk_off, buf + done, chunk)) {
        err = "FAT cluster read failed";
        return -1;
      }
      done += chunk;
      in_cluster = 0;
      if (done < want) cur = next_cluster(cur);
    }
    return static_cast<ssize_t>(done);
  }

 private:
  struct FatMeta {
    uint32_t first_cluster{};
    uint32_t size{};
    bool is_dir{};
  };

  uint32_t next_cluster(uint32_t c) const {
    if (bits_ == 32) {
      uint8_t raw[4];
      if (!stream_.read_exact(fat_offset_ + static_cast<uint64_t>(c) * 4, raw, 4)) return 0x0FFFFFFFu;
      const uint32_t v = u32_le(raw) & 0x0FFFFFFFu;
      return v >= 0x0FFFFFF8u ? 0 : v;
    }
    if (bits_ == 16) {
      uint8_t raw[2];
      if (!stream_.read_exact(fat_offset_ + static_cast<uint64_t>(c) * 2, raw, 2)) return 0;
      const uint16_t v = u16_le(raw);
      return v >= 0xFFF8u ? 0 : v;
    }
    const uint64_t off = fat_offset_ + (static_cast<uint64_t>(c) * 3) / 2;
    uint8_t raw[2];
    if (!stream_.read_exact(off, raw, 2)) return 0;
    uint16_t v = u16_le(raw);
    v = (c & 1) ? (v >> 4) : (v & 0x0FFFu);
    return v >= 0xFF8u ? 0 : v;
  }

  bool read_cluster_chain(uint32_t first, std::vector<uint8_t> &out,
                          std::vector<uint64_t> &offsets, size_t max_bytes) const {
    out.clear();
    offsets.clear();
    uint32_t cur = first;
    std::unordered_set<uint32_t> visited;
    while (cur >= 2 && cur < cluster_count_ + 2 && out.size() < max_bytes) {
      if (!visited.insert(cur).second) break;
      const uint64_t disk_off = data_offset_ + static_cast<uint64_t>(cur - 2) * cluster_size_;
      const size_t prev = out.size();
      out.resize(prev + static_cast<size_t>(cluster_size_));
      if (!stream_.read_exact(disk_off, out.data() + prev, static_cast<size_t>(cluster_size_))) {
        return false;
      }
      offsets.push_back(disk_off);
      cur = next_cluster(cur);
    }
    return true;
  }

  DecryptedStream stream_;
  uint16_t bps_{512};
  uint8_t spc_{1};
  uint16_t reserved_{};
  uint8_t num_fats_{};
  uint16_t root_entries_{};
  uint64_t fat_size_sectors_{};
  uint64_t cluster_count_{};
  uint64_t fat_offset_{};
  uint64_t root_dir_offset_{};
  uint64_t root_dir_bytes_{};
  uint64_t data_offset_{};
  uint64_t cluster_size_{};
  uint32_t root_cluster_{2};
  int bits_{32};
  const char *type_name_{"fat32"};
  std::unordered_map<uint64_t, FatMeta> entries_;
};

// ---------------- exFAT ----------------

class ExfatReader final : public NativeFs {
 public:
  explicit ExfatReader(DecryptedStream stream) : stream_(stream) {}

  bool init() {
    if (stream_.size < 512) return false;
    uint8_t b[512];
    if (!stream_.read_exact(0, b, 512)) return false;
    if (std::memcmp(b + 3, "EXFAT   ", 8) != 0) return false;
    const uint8_t bps_shift = b[108];
    const uint8_t spc_shift = b[109];
    if (bps_shift < 9 || bps_shift > 12 || spc_shift > 25 - bps_shift) return false;
    bps_ = 1u << bps_shift;
    cluster_size_ = static_cast<uint64_t>(bps_) << spc_shift;
    fat_offset_ = static_cast<uint64_t>(u32_le(b + 80)) * bps_;
    cluster_heap_offset_ = static_cast<uint64_t>(u32_le(b + 88)) * bps_;
    cluster_count_ = u32_le(b + 92);
    root_cluster_ = u32_le(b + 96);
    if (cluster_count_ == 0 || root_cluster_ < 2 || cluster_heap_offset_ >= stream_.size) return false;
    return true;
  }

  const char *fs_type() const override { return "exfat"; }
  uint32_t block_size() const override { return static_cast<uint32_t>(cluster_size_); }
  uint64_t root_inode() const override { return 1; }

  bool enumerate(uint64_t parent_inode, bool include_deleted,
                 pm_tsk_is_canceled_fn is_canceled, void *ctx,
                 std::vector<FsEntry> &out, std::string &err) override {
    out.clear();
    uint32_t first_cluster = root_cluster_;
    bool no_fat_chain = false;
    uint64_t dir_limit = 16ULL * 1024 * 1024;
    if (parent_inode != 1) {
      auto it = entries_.find(parent_inode);
      if (it == entries_.end() || !it->second.is_dir) {
        err = "unknown exFAT directory inode";
        return false;
      }
      first_cluster = it->second.first_cluster;
      no_fat_chain = it->second.no_fat_chain;
      if (it->second.size > 0) dir_limit = std::min<uint64_t>(it->second.size, dir_limit);
    }

    std::vector<uint8_t> dir_bytes;
    std::vector<uint64_t> chunk_offsets;
    if (!read_clusters(first_cluster, no_fat_chain, dir_limit, dir_bytes, chunk_offsets)) {
      err = "could not read exFAT directory";
      return false;
    }

    auto disk_offset_for = [&](size_t pos) -> uint64_t {
      const size_t idx = pos / static_cast<size_t>(cluster_size_);
      const size_t rem = pos % static_cast<size_t>(cluster_size_);
      return idx < chunk_offsets.size() ? chunk_offsets[idx] + rem : pos;
    };

    for (size_t pos = 0; pos + 32 <= dir_bytes.size(); pos += 32) {
      if (((pos / 32) & 255) == 0 && canceled(is_canceled, ctx)) {
        err = "operation canceled";
        return false;
      }
      const uint8_t etype = dir_bytes[pos];
      if (etype == 0x00) break;
      if (etype != 0x85 && etype != 0x05) continue;
      const bool deleted = (etype == 0x05);
      if (deleted && !include_deleted) continue;
      const uint8_t sec_cnt = dir_bytes[pos + 1];
      const uint16_t file_attr = u16_le(dir_bytes.data() + pos + 4);
      const bool is_dir = (file_attr & 0x0010) != 0;
      if (sec_cnt < 2 || pos + static_cast<size_t>(sec_cnt + 1) * 32 > dir_bytes.size()) continue;
      const uint8_t *stream_ent = dir_bytes.data() + pos + 32;
      const uint8_t stype = stream_ent[0];
      if (stype != (deleted ? 0x40 : 0xC0)) continue;
      const bool contiguous = (stream_ent[1] & 0x02) != 0;
      const uint8_t name_len = stream_ent[3];
      const uint64_t data_len = u64_le(stream_ent + 24);
      const uint32_t cluster = u32_le(stream_ent + 20);
      std::string name;
      uint8_t remaining = name_len;
      for (uint8_t s = 2; s <= sec_cnt && remaining > 0; ++s) {
        const uint8_t *nent = dir_bytes.data() + pos + static_cast<size_t>(s) * 32;
        if (nent[0] != (deleted ? 0x41 : 0xC1)) break;
        const uint8_t take = std::min<uint8_t>(remaining, 15);
        name += utf16le_to_utf8(nent + 2, take);
        remaining -= take;
      }
      if (!name.empty() && name != "." && name != "..") {
        const uint64_t inode = (disk_offset_for(pos) / 32) + 2;
        entries_[inode] = ExfatMeta{cluster, data_len, is_dir, contiguous};
        out.push_back(FsEntry{inode, std::move(name), is_dir ? "directory" : "file",
                              is_dir ? 0 : data_len, deleted});
      }
      pos += static_cast<size_t>(sec_cnt) * 32;
    }
    return true;
  }

  ssize_t read_file(uint64_t inode, uint64_t offset, uint8_t *buf, size_t len,
                    std::string &err) override {
    auto it = entries_.find(inode);
    if (it == entries_.end() || it->second.is_dir) {
      err = "unknown exFAT file inode";
      return -1;
    }
    const auto &meta = it->second;
    if (offset >= meta.size || len == 0) return 0;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(len, meta.size - offset));
    if (meta.first_cluster < 2) {
      std::memset(buf, 0, want);
      return static_cast<ssize_t>(want);
    }
    if (meta.no_fat_chain) {
      const uint64_t disk_off = cluster_heap_offset_ + static_cast<uint64_t>(meta.first_cluster - 2) * cluster_size_ + offset;
      if (!stream_.read_exact(disk_off, buf, want)) {
        err = "exFAT contiguous read failed";
        return -1;
      }
      return static_cast<ssize_t>(want);
    }
    uint32_t cur = meta.first_cluster;
    uint64_t skip = offset / cluster_size_;
    uint64_t in_cluster = offset % cluster_size_;
    size_t hops = 0;
    while (skip > 0 && cur >= 2 && cur < cluster_count_ + 2 && ++hops < 1048576) {
      cur = next_cluster(cur);
      --skip;
    }
    size_t done = 0;
    while (done < want && cur >= 2 && cur < cluster_count_ + 2 && ++hops < 1048576) {
      const size_t chunk = static_cast<size_t>(std::min<uint64_t>(want - done, cluster_size_ - in_cluster));
      const uint64_t disk_off = cluster_heap_offset_ + static_cast<uint64_t>(cur - 2) * cluster_size_ + in_cluster;
      if (!stream_.read_exact(disk_off, buf + done, chunk)) {
        err = "exFAT chained read failed";
        return -1;
      }
      done += chunk;
      in_cluster = 0;
      if (done < want) cur = next_cluster(cur);
    }
    return static_cast<ssize_t>(done);
  }

 private:
  struct ExfatMeta {
    uint32_t first_cluster{};
    uint64_t size{};
    bool is_dir{};
    bool no_fat_chain{};
  };

  uint32_t next_cluster(uint32_t c) const {
    uint8_t raw[4];
    if (!stream_.read_exact(fat_offset_ + static_cast<uint64_t>(c) * 4, raw, 4)) return 0;
    const uint32_t v = u32_le(raw);
    return (v < 2 || v >= 0xFFFFFFF7u) ? 0 : v;
  }

  bool read_clusters(uint32_t first, bool contiguous, uint64_t limit,
                     std::vector<uint8_t> &out, std::vector<uint64_t> &offsets) const {
    out.clear();
    offsets.clear();
    uint32_t cur = first;
    std::unordered_set<uint32_t> visited;
    while (cur >= 2 && cur < cluster_count_ + 2 && out.size() < limit) {
      if (!visited.insert(cur).second) break;
      const uint64_t disk_off = cluster_heap_offset_ + static_cast<uint64_t>(cur - 2) * cluster_size_;
      const size_t prev = out.size();
      const size_t take = static_cast<size_t>(std::min<uint64_t>(cluster_size_, limit - prev));
      out.resize(prev + take);
      if (!stream_.read_exact(disk_off, out.data() + prev, take)) return false;
      offsets.push_back(disk_off);
      cur = contiguous ? (cur + 1) : next_cluster(cur);
    }
    return true;
  }

  DecryptedStream stream_;
  uint32_t bps_{512};
  uint64_t cluster_size_{4096};
  uint64_t fat_offset_{};
  uint64_t cluster_heap_offset_{};
  uint32_t cluster_count_{};
  uint32_t root_cluster_{2};
  std::unordered_map<uint64_t, ExfatMeta> entries_;
};

std::unique_ptr<NativeFs> detect_native_fs(DecryptedStream stream) {
  auto ntfs = std::make_unique<NtfsReader>(stream);
  if (ntfs->init()) return ntfs;
  auto exfat = std::make_unique<ExfatReader>(stream);
  if (exfat->init()) return exfat;
  auto fat = std::make_unique<FatReader>(stream);
  if (fat->init()) return fat;
  return nullptr;
}

// ---------------------------------------------------------------------------
// Bridge Handles & JSON Protocol Implementation
// ---------------------------------------------------------------------------

struct SourceHandle {
  RawImage image;
  int pinned_fd{-1};
  std::vector<std::string> paths;
  std::unordered_map<std::string, VolumeRange> volumes;
  ~SourceHandle() { if (pinned_fd >= 0) ::close(pinned_fd); }
};

struct UnlockedHandle {
  libbfio_handle_t *range{};
  libbde_volume_t *volume{};
  std::unique_ptr<NativeFs> fs;
  uint64_t size{};
  ~UnlockedHandle() {
    fs.reset();
    if (volume) {
      libbde_error_t *error = nullptr;
      libbde_volume_close(volume, &error);
      if (error) libbde_error_free(&error);
      libbde_volume_free(&volume, &error);
      if (error) libbde_error_free(&error);
    }
    if (range) {
      libcerror_error_t *error = nullptr;
      libbfio_handle_free(&range, &error);
      if (error) libcerror_error_free(&error);
    }
  }
};

std::mutex g_mutex;
uint64_t g_next_handle = 1;
std::unordered_map<std::string, std::unique_ptr<SourceHandle>> g_sources;
std::unordered_map<std::string, std::unique_ptr<UnlockedHandle>> g_unlocked;

void wipe(void *data, size_t size) {
  volatile unsigned char *p = static_cast<volatile unsigned char *>(data);
  while (size--) *p++ = 0;
}

int copy_json(const json &response, pm_tsk_buffer *output) {
  if (!output) return 2;
  output->data = nullptr;
  output->len = 0;
  std::string encoded;
  try { encoded = response.dump(); } catch (...) { return 3; }
  auto *copy = static_cast<uint8_t *>(std::malloc(encoded.size()));
  if (!copy) return 3;
  std::memcpy(copy, encoded.data(), encoded.size());
  output->data = copy;
  output->len = encoded.size();
  return 0;
}

json error_json(const char *code, const std::string &message, bool recoverable = true) {
  return {{"error", {{"code", code}, {"message", message}, {"recoverable", recoverable}, {"details", json::object()}}}};
}

std::string next_handle(const char *prefix) {
  return std::string(prefix) + std::to_string(g_next_handle++);
}

std::string image_format(size_t count) { return count > 1 ? "split_raw" : "raw"; }

json segment_identity(const std::string &path, uint32_t ordinal) {
  std::error_code ec;
  auto canonical = std::filesystem::canonical(path, ec);
  const auto size = std::filesystem::file_size(path, ec);
  return {{"ordinal", ordinal}, {"canonical_path", ec ? path : canonical.string()},
          {"size", ec ? 0 : size}, {"sha256", nullptr}};
}

json source_identity(const SourceHandle &source) {
  json segments = json::array();
  uint64_t stable_id = 1469598103934665603ULL;
  for (uint32_t i = 0; i < source.paths.size(); ++i) {
    auto item = segment_identity(source.paths[i], i);
    const std::string identity_part = item["canonical_path"].get<std::string>() + ":" + std::to_string(item["size"].get<uint64_t>());
    for (const unsigned char byte : identity_part) { stable_id ^= byte; stable_id *= 1099511628211ULL; }
    segments.push_back(std::move(item));
  }
  return {{"source_id", "native-" + std::to_string(stable_id)},
          {"strength", "metadata_only"}, {"format", image_format(source.paths.size())},
          {"total_size", source.image.total_size},
          {"sector_size", source.image.sector_size}, {"segments", std::move(segments)},
          {"acquisition_id", nullptr}};
}

std::string sha256_hex(const void *data, size_t size) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(static_cast<const unsigned char *>(data), size, digest);
  static constexpr char hex[] = "0123456789abcdef";
  std::string encoded(SHA256_DIGEST_LENGTH * 2, '0');
  for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
    encoded[i * 2] = hex[digest[i] >> 4];
    encoded[i * 2 + 1] = hex[digest[i] & 0x0f];
  }
  wipe(digest, sizeof(digest));
  return encoded;
}

json file_object(const FsEntry &entry, const std::string &parent) {
  return {{"object_id", "file:" + std::to_string(entry.inode)}, {"parent_id", parent},
          {"native_key", std::to_string(entry.inode)}, {"name", entry.name}, {"path", entry.name},
          {"allocation", entry.deleted ? "unallocated" : "allocated"}, {"kind", "file"},
          {"entry_type", entry.entry_type}, {"size", entry.size}, {"inode", entry.inode},
          {"mode", nullptr}, {"uid", nullptr}, {"gid", nullptr}, {"meta_addr", entry.inode},
          {"name_addr", nullptr}, {"deleted", entry.deleted}, {"timestamps", json::object()}};
}

json capabilities() {
  return {{"result", "capabilities"}, {"payload", {
    {"protocol", "martyrdom.tsk-worker/v1"}, {"worker_version", "native-bridge-1"},
    {"backend", "vendored-libbde-native"}, {"backend_available", true},
    {"native_tsk_version", kNativeEngineVersion},
    {"formats", json::array({
      {{"format", "raw"}, {"probe", true}, {"open", true}, {"enumerate", true}, {"read", true}, {"detail", "native raw"}},
      {{"format", "split_raw"}, {"probe", true}, {"open", true}, {"enumerate", true}, {"read", true}, {"detail", "native split raw; BitLocker ranges must reside in one segment"}}
    })}, {"supports_volume_systems", true}, {"supports_filesystems", true},
    {"supports_deleted_entries", true}, {"supports_unallocated_ranges", false},
    {"supports_device_sources", false}, {"supports_bitlocker_recovery_password", true},
    {"bitlocker_random_access_only", true}, {"max_read_bytes", 4194304},
    {"max_enumerate_rows", 10000}, {"read_only", {
      {"worker_never_requests_write_access", true}, {"no_evidence_output_paths", true},
      {"source_identity_rechecked_on_open", true}, {"source_identity_rechecked_on_read", true},
      {"native_bridge_must_open_read_only", true}, {"decrypted_volume_is_never_materialized", true}}},
    {"notes", json::array({"BitLocker is exposed through bounded libbfio range reads and a built-in read-only filesystem engine"})}
  }}};
}

json execute(const json &request, const uint8_t *secret, size_t secret_len,
             pm_tsk_is_canceled_fn is_canceled, void *context) {
  if (request.value("protocol", "") != "martyrdom.tsk-worker/v1" || request.value("bridge_abi", 0) != 1)
    return error_json("INVALID_REQUEST", "unsupported bridge protocol or ABI", false);
  const auto &op = request.at("operation");
  const std::string operation = op.value("operation", "");
  if (canceled(is_canceled, context)) return error_json("CANCELED", "operation canceled");
  if (operation == "capabilities") return {{"result", capabilities()}};

  std::lock_guard<std::mutex> lock(g_mutex);
  if (operation == "probe") {
    const auto &source = op.at("source");
    const auto &segments = source.at("segments");
    if (segments.empty()) return error_json("INVALID_SOURCE", "source has no segments", false);
    SourceHandle probe;
    for (const auto &segment : segments) probe.paths.push_back(segment.at("path").get<std::string>());
    probe.pinned_fd = ::open(probe.paths[0].c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (probe.pinned_fd < 0) return error_json("SOURCE_PIN_FAILED", "could not pin first source segment read-only", false);
    const uint32_t sector = source.value("sector_size_hint", 512u);
    std::string open_err;
    if (!probe.image.open_segments(probe.paths, sector, open_err)) return error_json("TSK_OPEN_FAILED", open_err);
    return {{"result", {{"result", "probe"}, {"payload", {
      {"detected_format", image_format(probe.paths.size())}, {"confidence", "native_signature"},
      {"identity", source_identity(probe)}, {"open_supported", true},
      {"required_segments", probe.paths}, {"warnings", json::array()}}}}}};
  }
  if (operation == "open") {
    const auto &source = op.at("source");
    const auto &segments = source.at("segments");
    if (segments.empty()) return error_json("INVALID_SOURCE", "source has no segments", false);
    auto handle = std::make_unique<SourceHandle>();
    for (const auto &segment : segments) {
      handle->paths.push_back(segment.at("path").get<std::string>());
    }
    handle->pinned_fd = ::open(handle->paths[0].c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (handle->pinned_fd < 0) return error_json("SOURCE_PIN_FAILED", "could not pin first source segment read-only", false);
    const uint32_t sector = source.value("sector_size_hint", 512u);
    std::string open_err;
    if (!handle->image.open_segments(handle->paths, sector, open_err)) return error_json("TSK_OPEN_FAILED", open_err);
    json roots = json::array();
    PartitionTable pt;
    if (discover_partitions(handle->image, pt)) {
      const std::string vs_id = "vs:0";
      roots.push_back({{"object_id", vs_id}, {"parent_id", nullptr}, {"native_key", "0"},
        {"name", "volume system"}, {"path", "/"}, {"allocation", "allocated"},
        {"kind", "volume_system"}, {"scheme", pt.scheme},
        {"offset", 0}, {"length", handle->image.total_size}, {"block_size", pt.block_size}});
      for (const auto &vol : pt.volumes) {
        const std::string vid = "volume:" + std::to_string(vol.index) + ":" +
                                std::to_string(vol.offset) + ":" + std::to_string(vol.length);
        handle->volumes.emplace(vid, vol);
        roots.push_back({{"object_id", vid}, {"parent_id", vs_id}, {"native_key", std::to_string(vol.index)},
          {"name", vol.description}, {"path", "/" + vol.description},
          {"allocation", vol.allocated ? "allocated" : "unallocated"},
          {"kind", "volume"}, {"index", vol.index}, {"offset", vol.offset}, {"length", vol.length},
          {"description", vol.description}, {"allocated", vol.allocated}});
      }
    } else {
      const std::string vid = "volume:0:0:" + std::to_string(handle->image.total_size);
      handle->volumes.emplace(vid, VolumeRange{0, handle->image.total_size, 0, true, "whole image"});
      roots.push_back({{"object_id", vid}, {"parent_id", nullptr},
        {"native_key", "0"}, {"name", "whole image"}, {"path", "/"}, {"allocation", "allocated"},
        {"kind", "volume"}, {"index", 0}, {"offset", 0}, {"length", handle->image.total_size},
        {"description", "whole image"}, {"allocated", true}});
    }
    const std::string id = next_handle("source-");
    json identity = source_identity(*handle);
    g_sources.emplace(id, std::move(handle));
    return {{"result", {{"result", "open"}, {"payload", {{"handle", id}, {"identity", identity}, {"root_objects", roots}}}}}};
  }

  if (operation == "unlock_bitlocker") {
    if (!secret || secret_len == 0) return error_json("BITLOCKER_SECRET_REQUIRED", "recovery password is required", false);
    const std::string source_id = op.at("handle").get<std::string>();
    const std::string volume_id = op.at("volume_object_id").get<std::string>();
    auto source_it = g_sources.find(source_id);
    if (source_it == g_sources.end()) return error_json("UNKNOWN_HANDLE", "unknown source handle");
    auto volume_it = source_it->second->volumes.find(volume_id);
    if (volume_it == source_it->second->volumes.end()) return error_json("UNKNOWN_VOLUME_OBJECT", "volume_object_id is not an exact child of the source handle", false);
    const auto &range = volume_it->second;
    if (!range.allocated) return error_json("INVALID_VOLUME_OBJECT", "BitLocker unlock requires an allocated volume", false);
    if (source_it->second->paths.size() != 1) return error_json("BITLOCKER_SPLIT_RANGE_UNSUPPORTED", "BitLocker encrypted range must reside in one source segment");

    auto unlocked = std::make_unique<UnlockedHandle>();
    libcerror_error_t *bfio_error = nullptr;
    const int range_fd = ::dup(source_it->second->pinned_fd);
    struct stat pinned_stat{};
    const bool pinned_valid = range_fd >= 0 && ::fstat(range_fd, &pinned_stat) == 0 &&
                              range.offset <= static_cast<uint64_t>(pinned_stat.st_size) &&
                              range.length <= static_cast<uint64_t>(pinned_stat.st_size) - range.offset;
    auto *bounded = !pinned_valid ? nullptr : new (std::nothrow) BoundedIo{
      range_fd, range.offset, range.length, 0, pinned_stat.st_dev, pinned_stat.st_ino,
      pinned_stat.st_size, pinned_stat.st_mtim};
    if (!bounded || libbfio_handle_initialize(
          &unlocked->range, reinterpret_cast<intptr_t *>(bounded), bounded_free,
          bounded_clone, bounded_open, bounded_close, bounded_read, nullptr,
          bounded_seek, bounded_exists, bounded_is_open, bounded_get_size, 1,
          &bfio_error) != 1) {
      if (bounded) { if (bounded->fd >= 0) ::close(bounded->fd); delete bounded; }
      else if (range_fd >= 0) ::close(range_fd);
      if (bfio_error) libcerror_error_free(&bfio_error);
      return error_json("BFIO_RANGE_FAILED", "could not create pinned bounded read-only volume adapter");
    }
    libbde_error_t *bde_error = nullptr;
    if (libbde_volume_initialize(&unlocked->volume, &bde_error) != 1) {
      if (bde_error) libbde_error_free(&bde_error);
      return error_json("BITLOCKER_OPEN_FAILED", "could not initialize libbde volume");
    }
    BdeCancellation cancellation(unlocked->volume, is_canceled, context);
    if (libbde_volume_set_utf8_recovery_password(unlocked->volume, secret, secret_len, &bde_error) != 1 ||
        libbde_volume_open_file_io_handle(unlocked->volume, unlocked->range, LIBBDE_OPEN_READ, &bde_error) != 1 ||
        libbde_volume_unlock(unlocked->volume, &bde_error) != 1) {
      if (bde_error) libbde_error_free(&bde_error);
      if (cancellation.was_canceled()) return error_json("CANCELED", "operation canceled");
      return error_json("BITLOCKER_UNLOCK_FAILED", "recovery password did not unlock the selected volume");
    }
    if (cancellation.was_canceled()) return error_json("CANCELED", "operation canceled");
    size64_t clear_size = 0;
    if (libbde_volume_get_size(unlocked->volume, &clear_size, &bde_error) != 1 || clear_size == 0) {
      if (bde_error) libbde_error_free(&bde_error);
      return error_json("BITLOCKER_SIZE_FAILED", "could not determine decrypted volume size");
    }
    unlocked->size = clear_size;
    unlocked->fs = detect_native_fs(DecryptedStream{unlocked->volume, clear_size});
    json root = json::array();
    if (unlocked->fs) {
      const uint64_t root_inum = unlocked->fs->root_inode();
      root.push_back({{"object_id", "file:" + std::to_string(root_inum)}, {"parent_id", nullptr},
        {"native_key", std::to_string(root_inum)}, {"name", "/"}, {"path", "/"},
        {"allocation", "allocated"}, {"kind", "file_system"}, {"fs_type", unlocked->fs->fs_type()},
        {"offset", 0}, {"length", static_cast<uint64_t>(clear_size)},
        {"block_size", unlocked->fs->block_size()}, {"root_inode", root_inum}});
    } else {
      root.push_back({{"object_id", "decrypted:volume"}, {"parent_id", nullptr},
        {"native_key", "0"}, {"name", "decrypted BitLocker volume"}, {"path", "/"},
        {"allocation", "allocated"}, {"kind", "volume"}, {"index", 0}, {"offset", 0},
        {"length", static_cast<uint64_t>(clear_size)}, {"description", "decrypted BitLocker volume"},
        {"allocated", true}});
    }
    const std::string id = next_handle("bitlocker-");
    g_unlocked.emplace(id, std::move(unlocked));
    return {{"result", {{"result", "unlocked"}, {"payload", {{"handle", id}, {"scheme", "bitlocker"},
      {"read_only", true}, {"random_access", true}, {"root_objects", root}}}}}};
  }

  const std::string id = op.value("handle", "");
  auto unlocked_it = g_unlocked.find(id);
  if (operation == "enumerate" && unlocked_it != g_unlocked.end()) {
    auto *fs = unlocked_it->second->fs.get();
    if (!fs) {
      const auto parent = op.contains("parent_id") && !op["parent_id"].is_null()
                              ? op["parent_id"].get<std::string>() : std::string();
      if (parent != "decrypted:volume") return error_json("INVALID_PARENT", "parent_id is not an unlocked projection", false);
      return {{"result", {{"result", "enumerate"}, {"payload", {{"objects", json::array()}, {"next_cursor", nullptr}, {"scanned", 0}}}}}};
    }
    uint64_t parent_inode = fs->root_inode();
    if (op.contains("parent_id") && !op["parent_id"].is_null()) {
      const std::string parent = op["parent_id"].get<std::string>();
      if (parent.rfind("file:", 0) != 0) return error_json("INVALID_PARENT", "parent_id is not a filesystem object", false);
      parent_inode = std::stoull(parent.substr(5));
    }
    const size_t limit = op.value("limit", 1000u);
    const bool include_deleted = op.value("include_deleted", true);
    size_t start = 0;
    if (op.contains("cursor") && !op["cursor"].is_null()) {
      try { start = std::stoull(op["cursor"].get<std::string>()); }
      catch (...) { return error_json("INVALID_CURSOR", "cursor is invalid", false); }
    }
    std::vector<FsEntry> entries;
    std::string enum_err;
    if (!fs->enumerate(parent_inode, include_deleted, is_canceled, context, entries, enum_err)) {
      if (enum_err == "operation canceled") return error_json("CANCELED", "operation canceled");
      return error_json("TSK_ENUMERATE_FAILED", enum_err);
    }
    json objects = json::array();
    size_t i = start;
    for (; i < entries.size() && objects.size() < limit; ++i) {
      if (canceled(is_canceled, context)) return error_json("CANCELED", "operation canceled");
      objects.push_back(file_object(entries[i], "file:" + std::to_string(parent_inode)));
    }
    const uint64_t scanned = i >= start ? (i - start) : 0;
    const json next_cursor = i < entries.size() ? json(std::to_string(i)) : json(nullptr);
    return {{"result", {{"result", "enumerate"}, {"payload", {{"objects", objects}, {"next_cursor", next_cursor}, {"scanned", scanned}}}}}};
  }

  if (operation == "read" && unlocked_it != g_unlocked.end()) {
    if (op.at("target").value("target", "") != "object") return error_json("INVALID_READ_TARGET", "decrypted handles require an object target", false);
    const std::string object = op.at("target").at("object_id").get<std::string>();
    const uint64_t offset = op.at("offset").get<uint64_t>();
    const uint64_t length = op.at("length").get<uint64_t>();
    if (length > 4194304) return error_json("INVALID_READ_RANGE", "read length exceeds maximum bound", false);
    std::vector<uint8_t> bytes(static_cast<size_t>(length));
    ssize_t count = -1;
    if (object == "decrypted:volume" && !unlocked_it->second->fs) {
      if (offset > unlocked_it->second->size) return error_json("INVALID_READ_RANGE", "offset exceeds decrypted volume", false);
      const size_t bounded = std::min<uint64_t>(length, unlocked_it->second->size - offset);
      libbde_error_t *read_error = nullptr;
      count = libbde_volume_read_buffer_at_offset(unlocked_it->second->volume, bytes.data(), bounded, offset, &read_error);
      if (read_error) libbde_error_free(&read_error);
    } else {
      if (object.rfind("file:", 0) != 0 || !unlocked_it->second->fs) return error_json("INVALID_READ_TARGET", "object_id is not a file", false);
      const uint64_t inode = std::stoull(object.substr(5));
      std::string read_err;
      count = unlocked_it->second->fs->read_file(inode, offset, bytes.data(), bytes.size(), read_err);
      if (count < 0) return error_json("TSK_READ_FAILED", read_err.empty() ? "could not read unlocked projection" : read_err);
    }
    if (count < 0) return error_json("TSK_READ_FAILED", "could not read unlocked projection");
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string base64;
    for (size_t i = 0; i < static_cast<size_t>(count); i += 3) {
      uint32_t value = static_cast<uint32_t>(bytes[i]) << 16;
      if (i + 1 < static_cast<size_t>(count)) value |= static_cast<uint32_t>(bytes[i + 1]) << 8;
      if (i + 2 < static_cast<size_t>(count)) value |= static_cast<uint32_t>(bytes[i + 2]);
      base64.push_back(alphabet[(value >> 18) & 63]); base64.push_back(alphabet[(value >> 12) & 63]);
      base64.push_back(i + 1 < static_cast<size_t>(count) ? alphabet[(value >> 6) & 63] : '=');
      base64.push_back(i + 2 < static_cast<size_t>(count) ? alphabet[value & 63] : '=');
    }
    const std::string digest = sha256_hex(bytes.data(), static_cast<size_t>(count));
    wipe(bytes.data(), bytes.size());
    return {{"result", {{"result", "read"}, {"payload", {{"target", op.at("target")}, {"offset", offset},
      {"requested_length", length}, {"returned_length", count}, {"eof", static_cast<uint64_t>(count) < length},
      {"data_base64", base64}, {"sha256", digest}}}}}};
  }

  if (operation == "close") {
    if (auto it = g_unlocked.find(id); it != g_unlocked.end()) g_unlocked.erase(it);
    else if (auto it2 = g_sources.find(id); it2 != g_sources.end()) g_sources.erase(it2);
    else return error_json("UNKNOWN_HANDLE", "unknown native handle");
    return {{"result", {{"result", "closed"}, {"payload", {{"handle", id}}}}}};
  }
  return error_json("UNSUPPORTED_OPERATION", "operation is not supported by this native bridge");
}
}  // namespace

extern "C" {
uint32_t pm_tsk_bridge_abi_version(void) { return PM_TSK_BRIDGE_ABI_VERSION; }
const char *pm_tsk_version(void) { return kNativeEngineVersion; }
uint64_t pm_tsk_bridge_capabilities(void) { return PM_TSK_CAPABILITY_READ_ONLY_TSK | PM_TSK_CAPABILITY_BITLOCKER_RECOVERY_PASSWORD; }
int pm_tsk_execute_json(const uint8_t *request, size_t request_len, pm_tsk_is_canceled_fn cancel,
                        pm_tsk_progress_fn, void *context, pm_tsk_buffer *output) {
  try { return copy_json(execute(json::parse(request, request + request_len), nullptr, 0, cancel, context), output); }
  catch (const std::exception &) { return copy_json(error_json("INVALID_REQUEST", "invalid native bridge request", false), output); }
}
int pm_tsk_execute_json_with_secret(const uint8_t *request, size_t request_len, const uint8_t *secret,
                                    size_t secret_len, pm_tsk_is_canceled_fn cancel, pm_tsk_progress_fn,
                                    void *context, pm_tsk_buffer *output) {
  try { return copy_json(execute(json::parse(request, request + request_len), secret, secret_len, cancel, context), output); }
  catch (const std::exception &) { return copy_json(error_json("INVALID_REQUEST", "invalid native bridge request", false), output); }
}
void pm_tsk_free_buffer(pm_tsk_buffer buffer) { if (buffer.data) { wipe(buffer.data, buffer.len); std::free(buffer.data); } }
}

#else
#include <cstdlib>
#include <cstring>
namespace {
constexpr char kUnavailable[] = R"({"error":{"code":"NATIVE_BRIDGE_UNAVAILABLE","message":"in-tree bridge was built without the validated vendored libbde backend","recoverable":true,"details":{"capability_gate":"disabled"}}})";
int copy_response(pm_tsk_buffer *output) { if (!output) return 2; output->len = std::strlen(kUnavailable); output->data = static_cast<uint8_t *>(std::malloc(output->len)); if (!output->data) return 3; std::memcpy(output->data, kUnavailable, output->len); return 0; }
}
extern "C" {
uint32_t pm_tsk_bridge_abi_version(void) { return PM_TSK_BRIDGE_ABI_VERSION; }
const char *pm_tsk_version(void) { return nullptr; }
uint64_t pm_tsk_bridge_capabilities(void) { return 0; }
int pm_tsk_execute_json(const uint8_t *, size_t, pm_tsk_is_canceled_fn, pm_tsk_progress_fn, void *, pm_tsk_buffer *out) { return copy_response(out); }
int pm_tsk_execute_json_with_secret(const uint8_t *, size_t, const uint8_t *, size_t, pm_tsk_is_canceled_fn, pm_tsk_progress_fn, void *, pm_tsk_buffer *out) { return copy_response(out); }
void pm_tsk_free_buffer(pm_tsk_buffer buffer) { if (buffer.data) { std::memset(buffer.data, 0, buffer.len); std::free(buffer.data); } }
}
#endif
