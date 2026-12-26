#include "martyrdom_tsk_bridge.h"

#include <cassert>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <unistd.h>

int always_canceled(void *) { return 1; }

std::string field(const std::string &json, const std::string &name) {
  const std::string marker = "\"" + name + "\":\"";
  const auto start = json.find(marker);
  assert(start != std::string::npos);
  const auto value_start = start + marker.size();
  const auto end = json.find('"', value_start);
  assert(end != std::string::npos);
  return json.substr(value_start, end - value_start);
}

int main() {
  assert(pm_tsk_bridge_abi_version() == PM_TSK_BRIDGE_ABI_VERSION);
  const uint64_t capabilities = pm_tsk_bridge_capabilities();
  assert((capabilities & ~(PM_TSK_CAPABILITY_READ_ONLY_TSK |
                           PM_TSK_CAPABILITY_BITLOCKER_RECOVERY_PASSWORD)) == 0);
  if (capabilities != 0) {
    assert((capabilities & PM_TSK_CAPABILITY_READ_ONLY_TSK) != 0);
    assert((capabilities & PM_TSK_CAPABILITY_BITLOCKER_RECOVERY_PASSWORD) != 0);
    assert(pm_tsk_version() != nullptr);
  } else {
    assert(pm_tsk_version() == nullptr);
  }

  constexpr char request[] =
      R"({"protocol":"martyrdom.tsk-worker/v1","bridge_abi":1,"operation":{"operation":"unlock_bitlocker","handle":"missing","volume_object_id":"missing","recovery_password":"[REDACTED]"}})";
  constexpr char secret[] = "000000-000000-000000-000000-000000-000000-000000-000000";
  pm_tsk_buffer output{};
  const int status = pm_tsk_execute_json_with_secret(
      reinterpret_cast<const uint8_t *>(request), std::strlen(request),
      reinterpret_cast<const uint8_t *>(secret), std::strlen(secret), nullptr,
      nullptr, nullptr, &output);
  assert(status == 0);
  const std::string response(reinterpret_cast<char *>(output.data), output.len);
  assert(response.find(secret) == std::string::npos);
  assert(response.find("error") != std::string::npos);
  pm_tsk_free_buffer(output);

  constexpr char capabilities_request[] =
      R"({"protocol":"martyrdom.tsk-worker/v1","bridge_abi":1,"operation":{"operation":"capabilities"}})";
  output = {};
  assert(pm_tsk_execute_json(
             reinterpret_cast<const uint8_t *>(capabilities_request),
             std::strlen(capabilities_request), always_canceled, nullptr,
             nullptr, &output) == 0);
  const std::string canceled_response(reinterpret_cast<char *>(output.data),
                                      output.len);
  assert(canceled_response.find("CANCELED") != std::string::npos ||
         capabilities == 0);
  pm_tsk_free_buffer(output);

  if (capabilities != 0) {
    char path[] = "/tmp/martyrdom-tsk-bridge-XXXXXX";
    const int fd = mkstemp(path);
    assert(fd >= 0);
    assert(ftruncate(fd, 1024 * 1024) == 0);
    close(fd);
    const std::string open_request =
        std::string(R"({"protocol":"martyrdom.tsk-worker/v1","bridge_abi":1,"operation":{"operation":"open","source":{"kind":"image_files","segments":[{"path":")") +
        path + R"("}],"sector_size_hint":512,"metadata":{}}}})";
    output = {};
    assert(pm_tsk_execute_json(
               reinterpret_cast<const uint8_t *>(open_request.data()),
               open_request.size(), nullptr, nullptr, nullptr, &output) == 0);
    const std::string opened(reinterpret_cast<char *>(output.data), output.len);
    pm_tsk_free_buffer(output);
    const std::string handle = field(opened, "handle");
    const std::string volume = field(opened, "object_id");
    const std::string unlock_request =
        std::string(R"({"protocol":"martyrdom.tsk-worker/v1","bridge_abi":1,"operation":{"operation":"unlock_bitlocker","handle":")") +
        handle + R"(","volume_object_id":")" + volume +
        R"(","recovery_password":"[REDACTED]"}})";
    output = {};
    assert(pm_tsk_execute_json_with_secret(
               reinterpret_cast<const uint8_t *>(unlock_request.data()),
               unlock_request.size(), reinterpret_cast<const uint8_t *>(secret),
               std::strlen(secret), nullptr, nullptr, nullptr, &output) == 0);
    const std::string rejected(reinterpret_cast<char *>(output.data), output.len);
    assert(rejected.find("BITLOCKER_UNLOCK_FAILED") != std::string::npos);
    assert(rejected.find(secret) == std::string::npos);
    pm_tsk_free_buffer(output);
    unlink(path);

    // Verify native MBR partition table discovery without libtsk.
    char mbr_path[] = "/tmp/martyrdom-mbr-bridge-XXXXXX";
    const int mfd = mkstemp(mbr_path);
    assert(mfd >= 0);
    assert(ftruncate(mfd, 2 * 1024 * 1024) == 0);
    unsigned char mbr[512] = {};
    // Partition 1: NTFS (0x07), start LBA 2048, 2048 sectors (1 MiB)
    mbr[446 + 0] = 0x80;
    mbr[446 + 4] = 0x07;
    mbr[446 + 8] = 0x00; mbr[446 + 9] = 0x08; mbr[446 + 10] = 0x00; mbr[446 + 11] = 0x00;
    mbr[446 + 12] = 0x00; mbr[446 + 13] = 0x08; mbr[446 + 14] = 0x00; mbr[446 + 15] = 0x00;
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    assert(pwrite(mfd, mbr, sizeof(mbr), 0) == static_cast<ssize_t>(sizeof(mbr)));
    close(mfd);
    const std::string mbr_open =
        std::string(R"({"protocol":"martyrdom.tsk-worker/v1","bridge_abi":1,"operation":{"operation":"open","source":{"kind":"image_files","segments":[{"path":")") +
        mbr_path + R"("}],"sector_size_hint":512,"metadata":{}}}})";
    output = {};
    assert(pm_tsk_execute_json(
               reinterpret_cast<const uint8_t *>(mbr_open.data()),
               mbr_open.size(), nullptr, nullptr, nullptr, &output) == 0);
    const std::string mbr_opened(reinterpret_cast<char *>(output.data), output.len);
    pm_tsk_free_buffer(output);
    assert(mbr_opened.find(R"("scheme":"dos")") != std::string::npos);
    assert(mbr_opened.find("volume:1:1048576:1048576") != std::string::npos);
    unlink(mbr_path);
  }
  return 0;
}
