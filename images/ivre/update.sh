#!/bin/bash
# Regenerate requirements/requirements.lock (needs uv). IVRE itself follows its branch at
# each build: run this when the dependencies of its pyproject.toml change.
#
#   ./update.sh
set -euo pipefail
cd "$(dirname "$0")"

uv pip compile -q --generate-hashes --python-version 3.14 --python-platform x86_64-manylinux_2_36 \
    --only-binary :all: --no-header -o requirements/requirements.lock requirements/requirements.in

echo "Check requirements/requirements.in against the dependencies of pyproject.toml, then run 'make images test'."
