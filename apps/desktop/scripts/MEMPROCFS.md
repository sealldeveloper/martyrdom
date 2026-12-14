# Desktop snapshot packaging

`ci_package.py` stages `memory/snapshot.py`, `memory/NOTICE.txt` and a private `memory/python/` beside the executable on **Linux x86_64 (glibc)** and **Windows x86_64**. Linux aarch64 and both macOS release targets skip the helper: the pinned projects do not publish matching wheels. The interpreter is not bundled. Use standard 64-bit CPython 3.9+ (the wheels are `cp36-abi3`, but the helper uses `removesuffix`). Free-threaded builds and PyPy are not targeted. Linux also needs `libusb-1.0.so.0` for LeechCore.

From `apps/desktop`, using an existing build directory without a `memory/` subdirectory:

```sh
python3 scripts/test_bundle_memprocfs.py
python3 scripts/bundle_memprocfs.py linux x86_64 target/debug
```

For Windows use `windows x86_64` instead. Staging requires HTTPS access to `files.pythonhosted.org` and never imports either package. A checksum mismatch or missing required file aborts staging. The tests are offline.

When updating pins, review the exact URLs, SHA256 values, dependencies, selected members and licenses against [MemProcFS 5.19.4](https://pypi.org/pypi/memprocfs/5.19.4/json) and [LeechCorePyC 2.23.3](https://pypi.org/pypi/leechcorepyc/2.23.3/json) or their replacement versions. Release maintainers must separately provide corresponding source as required by AGPLv3/GPLv3 and review third-party redistribution terms; the bundled license texts and project URLs alone are not a source distribution.
