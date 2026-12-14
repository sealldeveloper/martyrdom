# In-tree read-only TSK and BitLocker bridge

This directory packages the existing `martyrdom_tsk_bridge.h` ABI against the
pinned private TSK/libbde prefix produced by `vendor/build.sh`. When that prefix
is absent, the same source builds a capability-disabled bridge and fails closed.
Capability is never inferred from an arbitrary system library.

The ABI now has two optional extensions while remaining ABI version 1:

- `pm_tsk_bridge_capabilities()` advertises reviewed read-only TSK and BitLocker
  recovery-password support.
- `pm_tsk_execute_json_with_secret()` receives the validated numerical recovery
  password separately from redacted JSON. Secrets never appear in argv,
  environment variables, bridge request JSON, responses, or a decrypted image.

The enabled backend opens raw/split-raw sources read-only, enumerates the volume
system, and requires an exact `volume_object_id` returned by that same open
handle. It creates a bounded libbfio range for only that partition, sets the
numerical recovery password before the libbde open, and exposes libbde reads to
TSK through `tsk_img_open_external`. A plaintext image is never materialized.
Split-image BitLocker ranges currently fail closed because the reviewed bounded
adapter is single-segment only.

Build and test:

```sh
native/tsk-bridge/vendor/build.sh
cmake -S native/tsk-bridge -B build/tsk-bridge -G Ninja \
  -DMARTYRDOM_REQUIRE_NATIVE_BACKEND=ON
cmake --build build/tsk-bridge
ctest --test-dir build/tsk-bridge --output-on-failure
```

A recovery-password known-answer image is intentionally not committed. The
bridge has been validated against the public cryptsetup fixture archive pinned
below. Fetch it into a disposable directory, verify the hash, and run the
streaming test without writing decrypted bytes:

```sh
curl -fL -o /tmp/bitlk-images.tar.xz \
  'https://gitlab.com/cryptsetup/cryptsetup/-/raw/d826e084c1b2df5fe515fd3a1f52e34a651c7cd3/tests/bitlk-images.tar.xz'
printf '%s  %s\n' \
  68bf5669f777668112d497234ebe2166b5feaf0e33b206b095b917f82937bd30 \
  /tmp/bitlk-images.tar.xz | sha256sum -c -
tar -xJf /tmp/bitlk-images.tar.xz -C /tmp bitlk-images/bitlk-aes-xts-128.img

MARTYRDOM_TSK_BRIDGE_PATH="$PWD/build/tsk-bridge/libmartyrdom_tsk_bridge.so" \
MARTYRDOM_BITLOCKER_FIXTURE=/tmp/bitlk-images/bitlk-aes-xts-128.img \
MARTYRDOM_BITLOCKER_RECOVERY_PASSWORD='235818-357951-253979-013365-241120-245575-342914-591910' \
python3 native/tsk-bridge/tests/bitlocker_fixture_test.py
```

The fixture authenticates and exposes a valid decrypted NTFS boot sector but
has deliberately incomplete filesystem metadata. The bridge therefore proves
successful unlock through its bounded `decrypted:volume` projection rather
than requiring directory enumeration to succeed. The test hashes an in-memory
bounded object read and never creates a plaintext image.
