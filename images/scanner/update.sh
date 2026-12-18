#!/bin/bash
# Pin the last release of each tool, with its checksum (needs curl and python3).
#
#   ./update.sh
set -euo pipefail
cd "$(dirname "$0")"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

latest() { # <repository>
    curl -fsS "https://api.github.com/repos/projectdiscovery/$1/releases/latest" |
        python3 -c "import json, sys; print(json.load(sys.stdin)['tag_name'].lstrip('v'))"
}

pin() { # <ARG prefix> <version> <url>
    curl -fsSL -o "$tmp/file" "$3"
    sum=$(sha256sum "$tmp/file" | cut -d' ' -f1)
    sed -i -e "s/^ARG $1_VERSION=.*/ARG $1_VERSION=$2/" -e "s/^ARG $1_SHA256=.*/ARG $1_SHA256=${sum}/" Dockerfile
    echo "$1 $2"
}

for tool in naabu dnsx httpx tlsx nuclei; do
    version=$(latest "$tool")
    pin "${tool^^}" "$version" \
        "https://github.com/projectdiscovery/$tool/releases/download/v${version}/${tool}_${version}_linux_amd64.zip"
done
version=$(latest nuclei-templates)
pin NUCLEI_TEMPLATES "$version" "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${version}.tar.gz"
echo "Compare the checksums with the ones published in each release, then run 'make images test'."
