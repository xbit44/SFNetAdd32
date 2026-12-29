# Test fixtures

`unified_build_selftest.py` retains the established SFMCONF, message-base,
`.NA`, writer-safety, PE/import, and XP-target checks.

`sftoss_cfg_reference_test.py` exercises the documented SFToss32 v1.07 CFG
grammar with valid legacy/multi-link fixtures, invalid conflict fixtures, and
generated maximum-limit cases.

Actual Win32 runtime testing remains required on Windows XP/Windows 7.
