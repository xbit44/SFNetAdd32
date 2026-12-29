# SFNetAdd32 v0.4b Beta 1 - SFToss32 v1.07 Multi-Link Parser

> For future builds, use the [XP build procedure](xp/README.md)
> and [Windows tests](README_BUILDING.md#future-win32-builds). The version,
> hashes and release results below refer to the published beta.

This source tree starts from the validated v0.4a Wizard Mode baseline and adds an
isolated read-only SFTOSS32.CFG parser.

Beta 1 supports:

- legacy flat single-link CFG files as implicit link `DEFAULT`;
- named `[LINK ...]` v1.07 multi-link files;
- global-before-link ordering;
- link, address, hub, OUTDIR, NETMAILZONE, AREA, and password-state validation;
- exact source line numbers for warnings and errors;
- unknown-line preservation;
- password summaries limited to `set` or `none`;
- normal opaque painting for every read-only Edit control.

Not yet included:

- final SFMCONF-to-link AREA ownership cross-validation;
- Wizard Mode named-link selection;
- CFG addition plans in dry runs;
- any production CFG writer.

The append-only conference writer is unchanged.
