# Building SFNetAdd32

## Future Win32 builds

Follow the [common XP build procedure](xp/README.md). From the repository
root with a populated LLVM cache, run the following command.

```sh
python3 -B source/xp/build.py "$HOME/sf-llvm17"
```

On a current Windows test host, replace RUN with the directory printed
by the driver. Use PowerShell from the repository root. Compare the printed
SHA-256 with the candidate's `build.json` before running the test.

```powershell
$candidate = '.\source\xp\out\RUN\SFNetAdd32.exe'
Get-FileHash -LiteralPath $candidate -Algorithm SHA256
& .\source\tests\test_windows.ps1 -Candidate $candidate
```

The driver verifies the committed PNG, ICO and RES hashes before using
the existing RES. Regenerate the icon with Pillow only for an intentional
art change. Review all three files and update the hashes together. The GUI
keeps its original dynamic-base setting. Both debug and release builds run
through the fixture checks. Only the release EXE is compared between builds.

The Windows smoke test opens a private copy, checks the title and 16 profiles
and closes it. On XP, use [the field tests](../docs/BETA_TESTING.txt) on
disposable files. Inspect both CFG formats, resize populated reports, check
duplicate tags and complete a wizard dry run. Stop before committing an append.

Keep the XP test record for the exact candidate. The following notes
describe the published beta. Use its tag to recover its original build tree.

## Reference for SFNetAdd32 v0.4b Beta 1

### Toolchain

The supplied build script is intended for a Linux or Unix shell with:

```text
clang 17 or newer
lld-link
python3 with Pillow
file
objdump
```

Run from the `source` directory:

```bash
chmod +x build.sh
./build.sh
```

Outputs are written to `source/build/`.

## Target

- C11
- PE32/i386
- Windows GUI OS/subsystem version 5.01
- Intended for 32-bit Windows XP SP2 and Windows 7
- Freestanding; no default C runtime
- No MSVCRT or UCRT dependency
- Conservative i386 code generation
- MMX, SSE, and SSE2 disabled
- ASLR disabled for XP loader compatibility
- The tagged build used `/Brepro`. Future builds use `/timestamp:0`

Compiler warning policy:

```text
-std=c11 -Wall -Wextra -Werror
```

## Tests

```bash
python3 tests/sftoss_cfg_reference_test.py \
  tests/fixtures/SFTOSS-CFG --tmp build/cfg-generated-tests

python3 tests/unified_build_selftest.py \
  --mconf tests/fixtures/SFMCONF.DAT \
  --message-zip tests/fixtures/MESSAGE.zip \
  --na-root tests/fixtures/FTN-NA \
  --profiles SFNetAdd32-profiles.ini \
  --source-root . \
  --exe build/SFNetAdd32.exe \
  --debug-exe build/SFNetAdd32-debug.exe
```

The v0.4b parser is read-only. It supports legacy flat single-link and v1.07
named multi-link CFG files. Packet passwords are represented only by set/none.

Run the two commands above for v0.4b. The unified test imports data checks
from the earlier selftest.py. Its standalone entry point targets an older
GUI. The v0.4b PE check recognizes both common spellings of Intel i386
reported by the file utility. Resource generation was checked with
Pillow 13.0.0 and reproduced the supplied ICO and RES bytes.
