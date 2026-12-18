#!/bin/bash
# Pin an IVRE commit, then regenerate requirements/requirements.lock (needs git and uv).
#
#   ./update.sh            keep the commit pinned in the Dockerfile
#   ./update.sh master     pin the last commit of a branch, or a tag, or a commit
set -euo pipefail
cd "$(dirname "$0")"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

ref=${1:-$(sed -n 's/^ARG IVRE_COMMIT=//p' Dockerfile)}

git clone -q --filter=blob:none --no-checkout https://github.com/ivre/ivre.git "$tmp/ivre"
commit=$(git -C "$tmp/ivre" rev-parse -q --verify "origin/$ref^{commit}" || git -C "$tmp/ivre" rev-parse --verify "$ref^{commit}")

# Same rule as the setuptools-scm settings of IVRE: next patch version, plus the distance to the last tag.
described=$(git -C "$tmp/ivre" describe --tags --match 'v*' --long "$commit")
tag=${described%-*-*}; distance=${described%-*}; distance=${distance##*-}
if [ "$distance" = 0 ]; then
    version=${tag#v}
else
    version="${tag#v}"; version="${version%.*}.$((${version##*.} + 1)).dev${distance}"
fi

uv pip compile -q --generate-hashes --python-version 3.14 --python-platform x86_64-manylinux_2_36 \
    --only-binary :all: --no-header -o requirements/requirements.lock requirements/requirements.in

sed -i -e "s/^ARG IVRE_VERSION=.*/ARG IVRE_VERSION=${version}/" -e "s/^ARG IVRE_COMMIT=.*/ARG IVRE_COMMIT=${commit}/" Dockerfile
echo "IVRE ${version} (${commit})"
echo "Check requirements/requirements.in against the dependencies of pyproject.toml, then run 'make images test'."
