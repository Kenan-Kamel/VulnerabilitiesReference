#!/bin/sh
# Builds the ZIP-01 harness against the f287777 amalgamation with ASan.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
AMAL=${AMAL:-$HERE/../../build-asan}
cc -g -O1 -fsanitize=address -fno-omit-frame-pointer \
   -I"$AMAL" -DSQLITE_OMIT_LOAD_EXTENSION \
   "$HERE/zip01_bsd_fread_harness.c" "$AMAL/sqlite3.c" \
   -lz -lm -lpthread -o "$HERE/zip01_harness"
echo "built $HERE/zip01_harness"
