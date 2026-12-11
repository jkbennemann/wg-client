#!/bin/sh
# Builds and runs the stale-connection reset lab (scripts/dev/stale-reset-lab.c), and the
# helper binary so the lab can also exercise the helper's own implementation
# (`wireguard-client-helper --reset-connections`). Compiles as you, runs the lab with sudo.
#
#   scripts/dev/stale-reset-lab.sh [-v] [--baseline-ms N] [--no-helper] [--build-only]
#
# The lab only touches lo0 aliases in 198.18.0.0/15 and 2001:2::/48, utun interfaces it
# creates itself, and host routes to its own test addresses; it removes all of them on exit.
# It does not talk to the installed helper or touch an active tunnel.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
sdk=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk
[ -d "$sdk" ] || sdk=$(xcrun --show-sdk-path)
export SDKROOT="$sdk"

helper=1
helper_args=""
build_only=0
args=""
for arg in "$@"; do
    case "$arg" in
        --no-helper) helper=0 ;;
        --build-only) build_only=1 ;;
        *) args="$args $arg" ;;
    esac
done

out=$(mktemp -d "${TMPDIR:-/tmp}/stale-reset-lab.XXXXXX")
trap 'rm -rf "$out"' EXIT INT TERM

clang -isysroot "$sdk" -O1 -Wall -Wno-unused-result -pthread \
    -o "$out/stale-reset-lab" "$root/scripts/dev/stale-reset-lab.c"

helper_args=""
if [ "$helper" = 1 ]; then
    (cd "$root" && swift build --product wireguard-client-helper >&2)
    bin=$(cd "$root" && swift build --show-bin-path)
    # Copied out of .build so the binary root runs is the one just built.
    cp "$bin/wireguard-client-helper" "$out/wireguard-client-helper"
    helper_args="--helper $out/wireguard-client-helper"
fi

if [ "$build_only" = 1 ]; then
    "$out/stale-reset-lab" --check-packets
    echo "Built the lab${helper_args:+ and the helper}; not running it (--build-only)." >&2
    exit 0
fi

if [ "$(id -u)" -eq 0 ]; then
    # shellcheck disable=SC2086
    "$out/stale-reset-lab" $helper_args $args
else
    echo "Running the lab as root (sudo)…" >&2
    # shellcheck disable=SC2086
    # Without a terminal sudo cannot ask; with SUDO_ASKPASS set, -A makes it use that program.
    sudo ${SUDO_ASKPASS:+-A} "$out/stale-reset-lab" $helper_args $args
fi
