#!/bin/bash
# Start IVRE, scan its own network with the scanner, import the results and
# test the whole, then remove everything.
#
#   tests/run.sh
#
# The images come from IVRE_IMAGE and SCANNER_IMAGE.
set -euo pipefail
cd "$(dirname "$0")/.."

compose() { docker compose --progress quiet -p ivre-smoke -f compose.yaml -f tests/compose.test.yaml "$@"; }

cleanup() {
    local code=$?
    set +e
    if [ "$code" -ne 0 ]; then compose ps -a; compose logs --tail 60; fi
    compose --profile scan --profile test --profile import down -v >/dev/null 2>&1
    exit "$code"
}
trap cleanup EXIT

for image in "$IVRE_IMAGE" "$SCANNER_IMAGE"; do
    for tool in /bin/sh /bin/bash /usr/bin/pip /usr/bin/apt; do
        # Docker exits with 127 when the program does not exist.
        code=0; docker run --rm --entrypoint "$tool" "$image" --version >/dev/null 2>&1 || code=$?
        if [ "$code" -ne 127 ]; then echo "$image contains $tool"; exit 1; fi
    done
done

compose up -d --wait mongodb web
compose up -d udp-target

# Nothing may be sent when a target is outside of the perimeter.
if compose run --rm scanner-outside run; then echo "a target outside of the perimeter was accepted"; exit 1; fi
# A SYN scan without the capability must fail, not fall back silently.
if compose run --rm -e SCAN_TYPE=syn scanner run; then echo "SYN scan without NET_RAW"; exit 1; fi

compose run --rm scanner run
compose run --rm import
compose run --rm test first

# The view follows the last run.
sleep 1
compose run --rm scanner-syn run
compose run --rm import
compose run --rm test second

if compose logs --no-log-prefix web | grep -E 'Traceback'; then echo "errors in the web interface"; exit 1; fi
echo "all tests passed"
