# hashcat-gui

[![CI Build](https://github.com/morisummer258/hashcat-gui/actions/workflows/ci.yml/badge.svg)](https://github.com/morisummer258/hashcat-gui/actions/workflows/ci.yml)
[![build result](https://build.opensuse.org/projects/home:rgroesslinger/packages/hashcat-gui/badge.svg?type=default)](https://build.opensuse.org/package/show/home:rgroesslinger/hashcat-gui)

A graphical user interface for [hashcat](https://github.com/hashcat/hashcat/), the password recovery utility.

![hashcat-gui](/screenshot.png)

## Features

- **All hashcat attack modes** — straight, combination, brute force, PCFG, table, generic feed, association, PRINCE and token mask, plus hybrid modes that pair a character mask with wordlists.
- **Preview and run** — the live preview shows the exact `hashcat` command, with optional short parameter names. Run it directly in a terminal of your choice, or copy it to the clipboard and take it from there.
- **A runnable example for each mode** — a bundled session with its own wordlist, rules or table lets you check the setup before running your own data.
- **Hash identification** — lists the modes matching a hash and applies the chosen one to the attack.
- **Encrypted archive import** — choose a ZIP or 7z archive, extract its password hashes, and select the matching hashcat mode automatically.
- **Potfile inspection** — shows cracked hashes and raw entries with masked plaintexts, export and statistics.
- **Session saving** — the last session is restored automatically; sessions and settings can be exported and imported.
- **Task history** — submitted tasks are saved locally, with their commands and cached recovered hashes available after restarting.
- **Real list management** — several wordlists, rule slots, PCFG rulesets, tables and feed arguments with per-row include checkboxes.
- **Native packaging** — packages for openSUSE, Fedora, Debian and Ubuntu, a Windows build, and a Linux AppImage.

## Installation

hashcat 8.1.0 or newer is required.

### Linux

Packages for openSUSE, Fedora, Debian and Ubuntu are hosted on the [openSUSE Build Service (OBS)](https://build.opensuse.org/package/show/home:rgroesslinger/hashcat-gui). You have the option to download the package directly or configure your package manager to automatically receive updates for future releases by adding the OBS repository. Instructions on how to add the repository can be found on the [download page](https://software.opensuse.org/download.html?project=home:rgroesslinger&package=hashcat-gui). You can verify the fingerprint of the OpenPGP key used for signing these packages on the [Signing keys page](https://build.opensuse.org/projects/home:rgroesslinger/signing_keys).

A Linux x86_64 **AppImage** is also available from the [release page](https://github.com/rgroesslinger/hashcat-gui/releases/). Download the `.AppImage`, make it executable (`chmod +x hashcat-gui-*.AppImage`) and run it. It needs glibc 2.43 or newer.

### Windows

Windows packages are available from the [release page](https://github.com/rgroesslinger/hashcat-gui/releases/).

## Build from source

Clone the repository:

```
git clone https://github.com/rgroesslinger/hashcat-gui
```

Alternatively, download the latest [source release](https://github.com/rgroesslinger/hashcat-gui/releases/). If you have a working Qt Creator setup you can open `CMakeLists.txt` and choose `Build ➔ Run`.

### Linux

- Install dependencies

| Distribution | Package installation command |
| - | ----- |
| Debian/Ubuntu | `apt install build-essential cmake qt6-base-dev qt6-tools-dev qt6-l10n-tools` |
| Fedora | `dnf install gcc-c++ cmake qt6-qtbase-devel qt6-qttools-devel qt6-linguist` |
| openSUSE | `zypper install gcc-c++ cmake qt6-base-devel qt6-linguist-devel` |
| Arch | `pacman -S --needed gcc cmake qt6-base qt6-tools` |

The Qt translation tools are optional - without them hashcat-gui still builds, just without the translated `.qm` files.

### Windows

- Install [MSYS2](https://www.msys2.org/) and launch the `MSYS2 UCRT64` terminal

- Install dependencies
```
pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,qt6-base,qt6-tools}
```

To launch `hashcat-gui.exe` from outside the MSYS2 terminal you need to add `C:\msys64\ucrt64\bin` to your PATH.

### Build

With the dependencies installed, the build is identical on both platforms:

```
cd hashcat-gui/
cmake -B build
cmake --build build -j$(nproc)
```

### Build targets

The custom targets below are invoked with `cmake --build build --target <name>`. Each is only defined when the tool it needs is installed, so a build without them is unaffected.

| Target | Effect | Requires |
| - | - | - |
| `update_translations` | Refresh the `translations/*.ts` catalogs | Qt6 LinguistTools |
| `clang-format` | Reformat all sources in place | clang-format |
| `clang-tidy` | Run the clang-tidy checks over the sources | clang-tidy |
| `clazy` | Run the clazy Qt checks over the sources | clazy-standalone |

Each target is described in more detail where it is used: [Translations](#translations) covers `update_translations`, [Code style](#code-style) covers `clang-format`, `clang-tidy` and `clazy`.

### Tests

Run the tests after building:

```
ctest --test-dir build --output-on-failure
```

The tests need the Qt6 Test module. If it is missing the build says so and simply has no tests to run. They need no display: they run with `QT_QPA_PLATFORM=offscreen`. To leave the tests out of the build entirely, configure with `-DBUILD_TESTING=OFF`.

### Import an encrypted ZIP or 7z archive

1. Click **Open…** beside the hash input and choose a `.zip` or `.7z` file.
2. In the import dialog, select an archive hash extractor. ZIP archives use `zip2john` from [John the Ripper Jumbo](https://www.openwall.com/john/); 7z archives use [7z2hashcat](https://github.com/philsmd/7z2hashcat) or John Jumbo's `7z2john`.
3. Click **Import**. The extracted hash file and its algorithm are applied to the current attack. Choose a wordlist or mask, then start password recovery as usual.

Extractors are separate tools; they are not bundled with hashcat-gui. The dialog searches `PATH` and the application's `tools/` directory, and remembers the tool selected after a successful import. A native executable needs no interpreter. Python or Perl scripts need the corresponding interpreter; leave the interpreter field empty for automatic discovery, or select its executable. On Windows, Perl discovery first checks for portable Strawberry Perl at `../perl/perl/bin/perl.exe` or `perl/perl/bin/perl.exe` relative to the extractor's directory, the application's `tools/` directory and the application directory, then searches `PATH`. An explicitly selected interpreter takes precedence. The extractor process also receives the interpreter's binary directory and any existing Strawberry Perl `c/bin` and `perl/site/bin` directories on its `PATH`. Perl-based 7z extractors need `Compress::Raw::Lzma` for compressed archive headers. Windows users can use the standalone `7z2hashcat.exe` build instead.

Import runs in the background and can be canceled. It reads the original archive and stores normalized hashes under the application's `imported-hashes/` data directory so saved sessions continue to work after restarting. The original archive remains available; deleting an imported hash file will make a session referencing it unusable.

Supported encryption includes 7z, WinZip AES, and PKZIP/ZipCrypto. Unencrypted archives, unsupported encryption, external data references, mixed hash modes and oversized hashes produce an error instead of changing the attack. ZIP entries with different passwords may require extracting an individual entry with `zip2john -o <entry>` and importing that hash file normally.

Tests for process handling and parsing run in the normal suite. To also exercise real extractors against the bundled synthetic archives, set `HASHCAT_GUI_TEST_ZIP_EXTRACTOR` and `HASHCAT_GUI_TEST_7Z_EXTRACTOR` to their executable paths before running CTest.

### Task history and recovered hashes

The **Task history** tab lists tasks submitted with **Start**, including the submission time, hash input, hash mode, session and command. Select a task and click **Refresh recovery** to read its recovered hashes and passwords from the potfile. The query uses the task's original hashcat executable, hash mode and potfile settings, and can be canceled. Successful query results are cached for the next launch.

Click **Delete selected record** to remove the selected task, or **Delete all records** to clear history after confirmation. Deletion removes the saved records, cached recovery results and their managed input snapshots. Original input files, potfiles and running cracking tasks are preserved.

History is saved separately from sessions under the application's `task-history/` data directory. Hash input files up to 8 MiB are copied before submission so a later `--remove` or deletion of the original does not lose the query input. For larger files or an unsuccessful copy, history uses the original file and displays a note. Tasks from before this feature was installed cannot be reconstructed automatically.

A submitted terminal does not report task completion to the GUI; history records submission and potfile recovery results. Select a known hash mode before submitting a task to enable potfile verification; tasks submitted with automatic mode detection, potfile saving disabled or Association mode cannot be refreshed against a potfile. Canceling a history query leaves the cracking task running.

### GitHub Actions

- **CI Build** (`.github/workflows/ci.yml`) runs on pushes and pull requests to `master`, and can also be started from the Actions tab. It builds and tests with GCC and Clang on Linux and Windows, plus an AddressSanitizer/UndefinedBehaviorSanitizer build on Linux. Qt translations are required in every build. JUnit reports and CTest logs are uploaded as artifacts for 14 days, including on test failures.
- **Publish release binaries** (`.github/workflows/build-release.yml`) builds a Windows x64 ZIP and a Linux x86_64 AppImage. Use **Run workflow** in the Actions tab to build the selected branch or tag and download packages with SHA-256 checksums from the run's artifacts. Manual runs do not publish a release.
- Publishing a GitHub Release also starts the packaging workflow. Update the `VERSION` in `CMakeLists.txt` before creating its tag; stable tags must be `vX.Y.Z` or `X.Y.Z` and match that version. Tags with suffixes such as `v0.10.0-rc1` must be marked as prereleases. Both packages must build and pass their deployment smoke tests before they are uploaded to the Release together with `SHA256SUMS.txt`. Pushing a tag alone does not start release packaging.

### Translations

The catalogs live in `translations/` and are compiled into the executable, so there is nothing to install at run time.

The UI follows a supported environment language by default; an explicit language can be chosen instead. Simplified and Traditional Chinese are supported, including archive import and task history. Unsupported languages use the English source text. Restart the application after changing the language in Settings.

The catalogs are refreshed with:

```
cmake --build build --target update_translations
```

A normal build compiles the committed catalogs to `.qm`.

### Code style

`.clang-format` encodes the project's style conventions. To reformat the sources in place:

```
cmake --build build --target clang-format
```

`.clang-tidy` runs over the sources in `src/` and the tests in `tests/` from a target:

```
cmake --build build --target clang-tidy -j$(nproc)
```

Its findings are warnings rather than errors, so the build still succeeds. Editor tooling that understands a compile database is served by the `compile_commands.json` CMake already writes into the build directory.

`clazy` analyzes the same sources for Qt-specific issues:

```
cmake --build build --target clazy -j$(nproc)
```

The `clazy` target checks `level0` and `level1` by default.
