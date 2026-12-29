# SFNetAdd32 v0.4b Beta 1

> For future builds, use the [XP build procedure](source/xp/README.md)
> and [Windows tests](source/README_BUILDING.md#future-win32-builds). The version,
> hashes and release results below refer to the published beta.

Add message conferences to Spitfire v3.7 from an FTN `.NA` file. Wizard Mode
walks you through node selection, inspection, backups and a dry run. New
conferences go at the end of each configured node's `SFMCONF.DAT`.
Existing conference numbers stay in place.

**[Download the Win32 ZIP with source](https://github.com/xbit44/SFNetAdd32/releases/download/v0.4b-beta1/SFNetAdd32-v0.4b-beta1.zip)** · [Release notes](https://github.com/xbit44/SFNetAdd32/releases/tag/v0.4b-beta1) · [SHA-256 checksums](https://github.com/xbit44/SFNetAdd32/releases/download/v0.4b-beta1/SHA256SUMS.txt)

## First run

1. Extract the ZIP to a dedicated writable folder such as `C:\SFNETADD32`.
   Keep `SFNetAdd32.exe` and `SFNetAdd32-profiles.ini` together.
2. Open **Wizard Mode**, confirm the node paths and shared MESSAGE folder,
   then run the read-only inspection. Test on copies first.
3. Review the imported names, the backup location and the dry run. Stop at
   the confirmation page to leave the conference files unchanged.

**Before typing YES**, back up MESSAGE and each node's SFMCONF.DAT. Close all
nodes and stop mail processing on the BBS host. The program checks local
processes only. Follow the [backup and restart procedure](docs/SAFETY_AND_BACKUPS.txt)
before reopening the board.

## Checking SFToss32

Under **Advanced Tools**, select the CFG on **Setup** and open **Report**.
Beta 1 reads legacy and v1.07 named links, checks routes and displays packet
passwords as set or none. It leaves the CFG unchanged. Assign new AREA tags
yourself and verify them with [SFToss32](https://github.com/xbit44/SFToss32)
using `SFTOSS32.EXE -check`.

[Example files](examples/) · [Multi-link notes](docs/SFTOSS32_MULTI_LINK_NOTES.txt) · [Distribution and MIT source license](docs/LICENSE.txt)

## Guides and source

- [Sysop guide](README.txt) and [backup and recovery steps](docs/SAFETY_AND_BACKUPS.txt)
- [Known limits](docs/KNOWN_LIMITATIONS.txt) and [beta checklist](docs/BETA_TESTING.txt)
- [Source overview](source/README.md) and [build instructions](source/README_BUILDING.md)

## Release verification

This is the August 4, 2026 Beta 1 release, packaged for GitHub on December 29,
2026. The ZIP includes the original `SFNetAdd32.exe`. The repository contains the
program source and build materials.

The original Windows GUI opened, loaded 16 profiles and closed normally.
The configuration tests covered four valid and 15 invalid examples. The
area-list tests covered 455 records from 14 files. No live conference append
was performed. The PE tests now accept both `Intel i386` and `Intel 80386`
from the host's file identification tool.

These checks used an x64 Windows host and Linux build tools. The local
LLVM 17.0.6 rebuild differed from the supplied EXE. The original executable
and program source are unchanged. Tests on older 32-bit Windows systems
remain separate from these checks.

| Original artifact | SHA-256 |
| --- | --- |
| SFNetAdd32.exe | `8eb31184c771bc442e6132779bd2ee204a357b027b03e010672fb1af755120e5` |
| August 4 ZIP | `b6b8841119cf3de6ee4efa0164e293749db99dba47fbe6752d78a1b90f6ebc5e` |

For the GitHub ZIP, use the checksum linked above. Its
[manifest](docs/SHA256_MANIFEST.txt) covers the packaged files.
[Report problems](https://github.com/xbit44/SFNetAdd32/issues) with the Windows version, steps and
sanitized results. Keep real caller records, mail and passwords private.
