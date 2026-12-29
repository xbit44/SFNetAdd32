#!/bin/sh
set -eu
python3 tests/sftoss_cfg_reference_test.py tests/fixtures/SFTOSS-CFG --tmp build/cfg-generated-tests
python3 tests/unified_build_selftest.py \
    --mconf tests/fixtures/SFMCONF.DAT --message-zip tests/fixtures/MESSAGE.zip \
    --na-root tests/fixtures/FTN-NA --profiles SFNetAdd32-profiles.ini \
    --source-root . --exe build/SFNetAdd32.exe --debug-exe build/SFNetAdd32-debug.exe
