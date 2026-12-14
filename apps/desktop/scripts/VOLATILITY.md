# Offline Volatility inventory helper

This distribution includes [Volatility 3 2.28.2](https://pypi.org/project/volatility3/2.28.2/), copyright 2019 Volatility Foundation, under the [Volatility Software License 1.0](https://www.volatilityfoundation.org/license/vsl-v1.0). Keep the accompanying license files with the executable.

Before distributing or making this integration available to others, publish all covered Additions, including the launcher, modifications, and software designed to execute Volatility and parse its output (including the Rust worker), in preferred editable source form through a freely accessible, widely used public distribution system. Publish covered data and content in editable form as well. Ensure you have the rights to do so. Private source and a binary-only release are not sufficient. See `LICENSE-volatility3.txt` for the controlling terms.

The helper accepts only the worker's offline inventory arguments or `-h`. It includes Python and pefile but no case-specific symbols or Volatility 2. Its one-file runtime needs executable temporary storage. It does not fetch symbols. Martyrdom's separate optional remote symbol lookup is independent of this executable.

Build on the target OS with Python 3.12+, venv and pip, for example:

```sh
python3 apps/desktop/scripts/bundle_volatility.py linux x86_64 techniques/volatility/target/release
```

The build downloads pinned engine wheels and PyInstaller into a temporary isolated environment. It tests the native binary without Python on PATH, using only synthetic input, and installs `volatility/vol` (`vol.exe` on Windows) under the specified directory.
