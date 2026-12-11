#!/bin/bash
# Builds dist/deps/wireguard-go from a pinned upstream commit, with its golang.org/x
# dependencies raised to pinned releases and a supported Go toolchain, so the binary
# carries current security fixes. (Upstream's go.mod lags behind on golang.org/x, and
# the Go standard library is compiled into the binary too.)
#
# Skips the build when dist/deps/wireguard-go already matches all pins.
# Requires: Go (any recent version; GOTOOLCHAIN fetches the pinned one, verified
# against the Go checksum database).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPS="$REPO_ROOT/dist/deps"
SRC="$REPO_ROOT/.build/wireguard-go-src"

WGGO_REPO="https://git.zx2c4.com/wireguard-go"
WGGO_COMMIT="b3bc704ef0ee21a36298601a9e1e5ff90377ac52"
GO_TOOLCHAIN="go1.27.5"
X_CRYPTO="v0.61.0"
X_NET="v0.65.0"
X_SYS="v0.51.0"

current() {
    local info
    info="$(go version -m "$DEPS/wireguard-go" 2>/dev/null)" || return 1
    echo "$info" | grep -q "^$DEPS/wireguard-go: $GO_TOOLCHAIN\$" &&
        echo "$info" | grep -q "vcs.revision=$WGGO_COMMIT" &&
        echo "$info" | grep -q "golang.org/x/crypto[[:space:]]*$X_CRYPTO" &&
        echo "$info" | grep -q "golang.org/x/net[[:space:]]*$X_NET" &&
        echo "$info" | grep -q "golang.org/x/sys[[:space:]]*$X_SYS"
}

if ! command -v go >/dev/null 2>&1; then
    echo "error: Go is required to build wireguard-go (brew install go)" >&2
    exit 1
fi

if [ -x "$DEPS/wireguard-go" ] && current; then
    echo "==> wireguard-go is current ($WGGO_COMMIT, $GO_TOOLCHAIN)"
    exit 0
fi

echo "==> Building wireguard-go ${WGGO_COMMIT:0:12} with $GO_TOOLCHAIN"
if [ ! -d "$SRC/.git" ]; then
    rm -rf "$SRC"
    git clone --quiet "$WGGO_REPO" "$SRC"
fi
git -C "$SRC" fetch --quiet origin master
git -C "$SRC" checkout --quiet --force "$WGGO_COMMIT"
git -C "$SRC" clean -fdq

export GOTOOLCHAIN="$GO_TOOLCHAIN"
export GOFLAGS="-mod=mod"
export MACOSX_DEPLOYMENT_TARGET=13.0
(
    cd "$SRC"
    go get "golang.org/x/crypto@$X_CRYPTO" "golang.org/x/net@$X_NET" "golang.org/x/sys@$X_SYS"
    go mod tidy
    # -buildvcs reports the modified go.mod as vcs.modified=true; the revision stays exact.
    go build -trimpath -ldflags "-s -w" -o "$DEPS/wireguard-go.new" .
)
mkdir -p "$DEPS"
mv -f "$DEPS/wireguard-go.new" "$DEPS/wireguard-go"
chmod 755 "$DEPS/wireguard-go"

current || { echo "error: built wireguard-go does not match the pins" >&2; go version -m "$DEPS/wireguard-go" >&2; exit 1; }
echo "Done: $DEPS/wireguard-go"
