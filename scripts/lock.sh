#!/bin/sh
# Write examples/requirements.txt, the hashed lock file the nightly example
# installs from. Versions already in the file are kept; to move them:
#   sh scripts/lock.sh --upgrade
set -eu
cd "$(dirname "$0")/.."
exec uv pip compile --quiet --generate-hashes --extra agent \
    --python-version 3.13 --python-platform x86_64-unknown-linux-gnu \
    --no-annotate --custom-compile-command "sh scripts/lock.sh" \
    -o examples/requirements.txt "$@" pyproject.toml examples/build.in
