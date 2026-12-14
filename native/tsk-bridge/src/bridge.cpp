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
#include <tsk/libtsk.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <sys/stat.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include <unistd.h>

namespace {
using json = nlohmann::json;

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

struct VolumeRange {
  uint64_t offset{};
  uint64_t length{};
  uint32_t index{};
  bool allocated{};
  std::string description;
};

struct SourceHandle {
  TSK_IMG_INFO *image{};
  int pinned_fd{-1};
  std::vector<std::string> paths;
  std::unordered_map<std::string, VolumeRange> volumes;
  ~SourceHandle() { if (image) tsk_img_close(image); if (pinned_fd >= 0) ::close(pinned_fd); }
};

struct UnlockedHandle {
  libbfio_handle_t *range{};
  libbde_volume_t *volume{};
  TSK_IMG_INFO *image{};
  TSK_FS_INFO *fs{};
  uint64_t size{};
  ~UnlockedHandle() {
    if (fs) tsk_fs_close(fs);
    if (image) tsk_img_close(image);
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

bool canceled(pm_tsk_is_canceled_fn fn, void *context) { return fn && fn(context) != 0; }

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
  uint64_t total = 0;
  uint64_t stable_id = 1469598103934665603ULL;
  for (uint32_t i = 0; i < source.paths.size(); ++i) {
    auto item = segment_identity(source.paths[i], i);
    total += item["size"].get<uint64_t>();
    const std::string identity_part = item["canonical_path"].get<std::string>() + ":" + std::to_string(item["size"].get<uint64_t>());
    for (const unsigned char byte : identity_part) { stable_id ^= byte; stable_id *= 1099511628211ULL; }
    segments.push_back(std::move(item));
  }
  return {{"source_id", "native-" + std::to_string(stable_id)},
          {"strength", "metadata_only"}, {"format", image_format(source.paths.size())},
          {"total_size", static_cast<uint64_t>(source.image->size)},
          {"sector_size", source.image->sector_size}, {"segments", std::move(segments)},
          {"acquisition_id", nullptr}};
}

struct VolumeWalkContext {
  SourceHandle *source;
  json *objects;
  std::string parent;
};

TSK_WALK_RET_ENUM volume_walk(TSK_VS_INFO *vs, const TSK_VS_PART_INFO *part, void *opaque) {
  auto *ctx = static_cast<VolumeWalkContext *>(opaque);
  const uint64_t offset = static_cast<uint64_t>(part->start) * vs->block_size;
  const uint64_t length = static_cast<uint64_t>(part->len) * vs->block_size;
  const std::string id = "volume:" + std::to_string(part->addr) + ":" + std::to_string(offset) + ":" + std::to_string(length);
  const bool allocated = (part->flags & TSK_VS_PART_FLAG_ALLOC) != 0;
  const std::string description = part->desc ? part->desc : "partition";
  ctx->source->volumes.emplace(id, VolumeRange{offset, length, static_cast<uint32_t>(part->addr), allocated, description});
  ctx->objects->push_back({{"object_id", id}, {"parent_id", ctx->parent}, {"native_key", std::to_string(part->addr)},
    {"name", description}, {"path", "/" + description}, {"allocation", allocated ? "allocated" : "unallocated"},
    {"kind", "volume"}, {"index", part->addr}, {"offset", offset}, {"length", length},
    {"description", description}, {"allocated", allocated}});
  return TSK_WALK_CONT;
}

struct ExternalBdeImage {
  // TSK requires its image structure to be the first member supplied to
  // tsk_img_open_external; the callback recovers the owning adapter by cast.
  TSK_IMG_INFO image{};
  libbde_volume_t *volume{};
};

void bde_stat(TSK_IMG_INFO *, FILE *) {}

ssize_t mapped_bde_read(TSK_IMG_INFO *img, TSK_OFF_T offset, char *buffer, size_t length) {
  auto *external = reinterpret_cast<ExternalBdeImage *>(img);
  if (!external->volume) return -1;
  if (offset < 0 || static_cast<uint64_t>(offset) >= static_cast<uint64_t>(img->size)) return 0;
  length = std::min<uint64_t>(length, static_cast<uint64_t>(img->size) - static_cast<uint64_t>(offset));
  libbde_error_t *error = nullptr;
  const auto count = libbde_volume_read_buffer_at_offset(external->volume, buffer, length, offset, &error);
  if (error) libbde_error_free(&error);
  return count;
}

void mapped_bde_close(TSK_IMG_INFO *img) {
  delete reinterpret_cast<ExternalBdeImage *>(img);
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

json file_object(const TSK_FS_FILE *file, const TSK_FS_NAME *name, const std::string &parent) {
  const std::string filename = name && name->name ? name->name : "";
  const uint64_t inode = name ? name->meta_addr : (file && file->meta ? file->meta->addr : 0);
  const bool deleted = name && (name->flags & TSK_FS_NAME_FLAG_UNALLOC);
  std::string type = "unknown";
  if (name) {
    if (TSK_FS_IS_DIR_NAME(name->type)) type = "directory";
    else if (name->type == TSK_FS_NAME_TYPE_REG) type = "file";
    else if (name->type == TSK_FS_NAME_TYPE_LNK) type = "symlink";
    else if (name->type != TSK_FS_NAME_TYPE_UNDEF) type = "special";
  }
  const uint64_t size = file && file->meta ? file->meta->size : 0;
  return {{"object_id", "file:" + std::to_string(inode)}, {"parent_id", parent},
          {"native_key", std::to_string(inode)}, {"name", filename}, {"path", filename},
          {"allocation", deleted ? "unallocated" : "allocated"}, {"kind", "file"},
          {"entry_type", type}, {"size", size}, {"inode", inode}, {"mode", nullptr},
          {"uid", nullptr}, {"gid", nullptr}, {"meta_addr", inode}, {"name_addr", nullptr},
          {"deleted", deleted}, {"timestamps", json::object()}};
}

json capabilities() {
  return {{"result", "capabilities"}, {"payload", {
    {"protocol", "martyrdom.tsk-worker/v1"}, {"worker_version", "native-bridge-1"},
    {"backend", "vendored-libtsk-libbde"}, {"backend_available", true},
    {"native_tsk_version", tsk_version_get_str()},
    {"formats", json::array({
      {{"format", "raw"}, {"probe", true}, {"open", true}, {"enumerate", true}, {"read", true}, {"detail", "vendored raw"}},
      {{"format", "split_raw"}, {"probe", true}, {"open", true}, {"enumerate", true}, {"read", true}, {"detail", "vendored split raw; BitLocker ranges must reside in one segment"}}
    })}, {"supports_volume_systems", true}, {"supports_filesystems", true},
    {"supports_deleted_entries", true}, {"supports_unallocated_ranges", false},
    {"supports_device_sources", false}, {"supports_bitlocker_recovery_password", true},
    {"bitlocker_random_access_only", true}, {"max_read_bytes", 4194304},
    {"max_enumerate_rows", 10000}, {"read_only", {
      {"worker_never_requests_write_access", true}, {"no_evidence_output_paths", true},
      {"source_identity_rechecked_on_open", true}, {"source_identity_rechecked_on_read", true},
      {"native_bridge_must_open_read_only", true}, {"decrypted_volume_is_never_materialized", true}}},
    {"notes", json::array({"BitLocker is exposed through bounded libbfio range reads and an external libtsk image"})}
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
    std::vector<const char *> paths;
    for (const auto &segment : segments) probe.paths.push_back(segment.at("path").get<std::string>());
    for (const auto &path : probe.paths) paths.push_back(path.c_str());
    probe.pinned_fd = ::open(probe.paths[0].c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (probe.pinned_fd < 0) return error_json("SOURCE_PIN_FAILED", "could not pin first source segment read-only", false);
    const uint32_t sector = source.value("sector_size_hint", 512u);
    probe.image = tsk_img_open_utf8(static_cast<int>(paths.size()), paths.data(), TSK_IMG_TYPE_RAW, sector);
    if (!probe.image) return error_json("TSK_OPEN_FAILED", tsk_error_get());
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
    std::vector<const char *> paths;
    for (const auto &segment : segments) {
      handle->paths.push_back(segment.at("path").get<std::string>());
    }
    for (const auto &path : handle->paths) paths.push_back(path.c_str());
    handle->pinned_fd = ::open(handle->paths[0].c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (handle->pinned_fd < 0) return error_json("SOURCE_PIN_FAILED", "could not pin first source segment read-only", false);
    const uint32_t sector = source.value("sector_size_hint", 512u);
    handle->image = tsk_img_open_utf8(static_cast<int>(paths.size()), paths.data(), TSK_IMG_TYPE_RAW, sector);
    if (!handle->image) return error_json("TSK_OPEN_FAILED", tsk_error_get());
    json roots = json::array();
    TSK_VS_INFO *vs = tsk_vs_open(handle->image, 0, TSK_VS_TYPE_DETECT);
    if (vs) {
      const std::string vs_id = "vs:0";
      roots.push_back({{"object_id", vs_id}, {"parent_id", nullptr}, {"native_key", "0"},
        {"name", "volume system"}, {"path", "/"}, {"allocation", "allocated"},
        {"kind", "volume_system"}, {"scheme", tsk_vs_type_toname(vs->vstype)},
        {"offset", 0}, {"length", static_cast<uint64_t>(handle->image->size)}, {"block_size", vs->block_size}});
      VolumeWalkContext walk{handle.get(), &roots, vs_id};
      tsk_vs_part_walk(vs, 0, vs->part_count - 1, TSK_VS_PART_FLAG_ALL, volume_walk, &walk);
      tsk_vs_close(vs);
    } else {
      handle->volumes.emplace("volume:0:0:" + std::to_string(handle->image->size),
                              VolumeRange{0, static_cast<uint64_t>(handle->image->size), 0, true, "whole image"});
      roots.push_back({{"object_id", "volume:0:0:" + std::to_string(handle->image->size)}, {"parent_id", nullptr},
        {"native_key", "0"}, {"name", "whole image"}, {"path", "/"}, {"allocation", "allocated"},
        {"kind", "volume"}, {"index", 0}, {"offset", 0}, {"length", static_cast<uint64_t>(handle->image->size)},
        {"description", "whole image"}, {"allocated", true}});
      tsk_error_reset();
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
    // libbde requires recovery material before opening the volume. A watcher
    // converts coordinator cancellation into libbde's abort signal during the
    // potentially expensive recovery-password KDF/open path.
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
    auto *external = new (std::nothrow) ExternalBdeImage{};
    if (!external) return error_json("TSK_EXTERNAL_OPEN_FAILED", "could not allocate decrypted random-access adapter");
    external->volume = unlocked->volume;
    unlocked->image = tsk_img_open_external(&external->image, static_cast<TSK_OFF_T>(clear_size), source_it->second->image->sector_size,
                                             mapped_bde_read, mapped_bde_close, bde_stat);
    if (!unlocked->image) {
      delete external;
      return error_json("TSK_EXTERNAL_OPEN_FAILED", tsk_error_get());
    }
    unlocked->fs = tsk_fs_open_img(unlocked->image, 0, TSK_FS_TYPE_DETECT);
    json root = json::array();
    if (unlocked->fs) {
      root.push_back({{"object_id", "file:" + std::to_string(unlocked->fs->root_inum)}, {"parent_id", nullptr},
        {"native_key", std::to_string(unlocked->fs->root_inum)}, {"name", "/"}, {"path", "/"},
        {"allocation", "allocated"}, {"kind", "file_system"}, {"fs_type", tsk_fs_type_toname(unlocked->fs->ftype)},
        {"offset", 0}, {"length", static_cast<uint64_t>(clear_size)}, {"block_size", unlocked->fs->block_size},
        {"root_inode", unlocked->fs->root_inum}});
    } else {
      // A successfully authenticated BitLocker volume remains useful even when
      // its inner filesystem is absent, deliberately partial, or unsupported.
      // Preserve it as a bounded random-access projection instead of treating
      // filesystem parser failure as an unlock failure.
      tsk_error_reset();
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
    auto *fs = unlocked_it->second->fs;
    if (!fs) {
      const auto parent = op.contains("parent_id") && !op["parent_id"].is_null()
                              ? op["parent_id"].get<std::string>() : std::string();
      if (parent != "decrypted:volume") return error_json("INVALID_PARENT", "parent_id is not an unlocked projection", false);
      return {{"result", {{"result", "enumerate"}, {"payload", {{"objects", json::array()}, {"next_cursor", nullptr}, {"scanned", 0}}}}}};
    }
    uint64_t parent_inode = fs->root_inum;
    if (op.contains("parent_id") && !op["parent_id"].is_null()) {
      const std::string parent = op["parent_id"].get<std::string>();
      if (parent.rfind("file:", 0) != 0) return error_json("INVALID_PARENT", "parent_id is not a filesystem object", false);
      parent_inode = std::stoull(parent.substr(5));
    }
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, parent_inode);
    if (!dir) return error_json("TSK_ENUMERATE_FAILED", tsk_error_get());
    json objects = json::array();
    const size_t limit = op.value("limit", 1000u);
    const bool include_deleted = op.value("include_deleted", true);
    size_t start = 0;
    if (op.contains("cursor") && !op["cursor"].is_null()) {
      try { start = std::stoull(op["cursor"].get<std::string>()); }
      catch (...) { tsk_fs_dir_close(dir); return error_json("INVALID_CURSOR", "cursor is invalid", false); }
    }
    size_t i = start;
    for (; i < tsk_fs_dir_getsize(dir) && objects.size() < limit; ++i) {
      if (canceled(is_canceled, context)) { tsk_fs_dir_close(dir); return error_json("CANCELED", "operation canceled"); }
      const TSK_FS_NAME *name = tsk_fs_dir_get_name(dir, i);
      if (!name || !name->name || !std::strcmp(name->name, ".") || !std::strcmp(name->name, "..")) continue;
      if (!include_deleted && (name->flags & TSK_FS_NAME_FLAG_UNALLOC)) continue;
      TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
      objects.push_back(file_object(file, name, "file:" + std::to_string(parent_inode)));
    }
    const uint64_t scanned = i - start;
    const json next_cursor = i < tsk_fs_dir_getsize(dir) ? json(std::to_string(i)) : json(nullptr);
    tsk_fs_dir_close(dir);
    return {{"result", {{"result", "enumerate"}, {"payload", {{"objects", objects}, {"next_cursor", next_cursor}, {"scanned", scanned}}}}}};
  }

  if (operation == "read" && unlocked_it != g_unlocked.end()) {
    if (op.at("target").value("target", "") != "object") return error_json("INVALID_READ_TARGET", "decrypted handles require an object target", false);
    const std::string object = op.at("target").at("object_id").get<std::string>();
    const uint64_t offset = op.at("offset").get<uint64_t>();
    const uint64_t length = op.at("length").get<uint64_t>();
    std::vector<char> bytes(static_cast<size_t>(length));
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
      TSK_FS_FILE *file = tsk_fs_file_open_meta(unlocked_it->second->fs, nullptr, inode);
      if (!file) return error_json("TSK_READ_FAILED", tsk_error_get());
      count = tsk_fs_file_read(file, offset, bytes.data(), bytes.size(), TSK_FS_FILE_READ_FLAG_NONE);
      tsk_fs_file_close(file);
    }
    if (count < 0) return error_json("TSK_READ_FAILED", "could not read unlocked projection");
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string base64;
    for (size_t i = 0; i < static_cast<size_t>(count); i += 3) {
      uint32_t value = static_cast<unsigned char>(bytes[i]) << 16;
      if (i + 1 < static_cast<size_t>(count)) value |= static_cast<unsigned char>(bytes[i + 1]) << 8;
      if (i + 2 < static_cast<size_t>(count)) value |= static_cast<unsigned char>(bytes[i + 2]);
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
} // namespace

extern "C" {
uint32_t pm_tsk_bridge_abi_version(void) { return PM_TSK_BRIDGE_ABI_VERSION; }
const char *pm_tsk_version(void) { return tsk_version_get_str(); }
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
constexpr char kUnavailable[] = R"({"error":{"code":"NATIVE_BRIDGE_UNAVAILABLE","message":"in-tree bridge was built without the validated vendored libtsk/libbde backend","recoverable":true,"details":{"capability_gate":"disabled"}}})";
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
