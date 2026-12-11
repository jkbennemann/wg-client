#!/bin/bash
# Builds a self-contained `openvpn` binary for the app bundle: OpenVPN linked
# statically against OpenSSL, so the only libraries it loads are macOS's own.
#
# The helper runs openvpn as root, so it must not load anything from a
# user-writable place such as the Homebrew prefix; that is why the Homebrew
# bottle (linked to /opt/homebrew/opt/openssl@N) is not used.
#
# Output: dist/deps/openvpn and dist/deps/licenses/{OpenVPN,OpenSSL}/
# Requires: Xcode Command Line Tools, curl, perl (both ship with macOS).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPS="$REPO_ROOT/dist/deps"
WORK="$REPO_ROOT/.build/openvpn-build"

OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"

OPENVPN_VERSION="2.7.10"
OPENVPN_SHA256="0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63"
OPENVPN_URL="https://swupdate.openvpn.net/community/releases/openvpn-$OPENVPN_VERSION.tar.gz"

export MACOSX_DEPLOYMENT_TARGET=13.0
# The sources unpack inside this repo; keep their build from stamping its git hash into
# `openvpn --version`.
export GIT_CEILING_DIRECTORIES="$WORK"
JOBS="$(sysctl -n hw.ncpu)"

case "$(uname -m)" in
    arm64)  OPENSSL_TARGET="darwin64-arm64-cc" ;;
    x86_64) OPENSSL_TARGET="darwin64-x86_64-cc" ;;
    *) echo "error: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

# Nothing to do while the existing binary matches both pins.
if [ -x "$DEPS/openvpn" ] && [ -f "$DEPS/licenses/SOURCES.txt" ] &&
    "$DEPS/openvpn" --version 2>/dev/null | grep -q "^OpenVPN $OPENVPN_VERSION " &&
    "$DEPS/openvpn" --version 2>/dev/null | grep -q "OpenSSL $OPENSSL_VERSION "; then
    echo "==> openvpn is current (OpenVPN $OPENVPN_VERSION, OpenSSL $OPENSSL_VERSION)"
    exit 0
fi

mkdir -p "$WORK" "$DEPS"
cd "$WORK"

# The default SDK may not match the selected toolchain (e.g. Xcode selected while
# `xcrun` resolves to a newer Command Line Tools SDK whose .tbd files the older linker
# rejects). Link a trivial program first and fall back to the toolchain's own SDK.
probe() { printf 'int main(void){return 0;}\n' | cc -x c - -o "$WORK/probe" 2>/dev/null; }
if ! probe; then
    SDK="$(xcode-select -p)/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
    if [ -d "$SDK" ] && SDKROOT="$SDK" probe; then
        export SDKROOT="$SDK"
        echo "==> Using SDK $SDKROOT"
    else
        echo "error: the C compiler cannot link programs; check xcode-select -p and the installed SDKs" >&2
        exit 1
    fi
fi
rm -f "$WORK/probe"

fetch() {
    local url="$1" sha="$2" file
    file="$(basename "$url")"
    if [ ! -f "$file" ] || ! echo "$sha  $file" | shasum -a 256 -c --status; then
        echo "==> Downloading $file"
        curl -fL --retry 3 -o "$file.part" "$url"
        mv "$file.part" "$file"
    fi
    echo "$sha  $file" | shasum -a 256 -c --status || {
        echo "error: checksum mismatch for $file" >&2
        exit 1
    }
}

fetch "$OPENSSL_URL" "$OPENSSL_SHA256"
fetch "$OPENVPN_URL" "$OPENVPN_SHA256"

# --- OpenSSL (static) --------------------------------------------------------
SSL_PREFIX="$WORK/openssl-$OPENSSL_VERSION-root"
if [ ! -f "$SSL_PREFIX/lib/libcrypto.a" ]; then
    echo "==> Building OpenSSL $OPENSSL_VERSION (static)"
    rm -rf "openssl-$OPENSSL_VERSION" "$SSL_PREFIX"
    tar xzf "openssl-$OPENSSL_VERSION.tar.gz"
    (
        cd "openssl-$OPENSSL_VERSION"
        # no-module/no-engine: nothing is ever loaded from disk at runtime.
        ./Configure "$OPENSSL_TARGET" no-shared no-module no-engine no-tests no-docs \
            no-legacy --prefix="$SSL_PREFIX" --libdir=lib \
            --openssldir=/Library/PrivilegedHelperTools/WGClient/ssl
        make -j"$JOBS" build_libs >/dev/null
        make install_dev >/dev/null
    )
fi

# --- OpenVPN -------------------------------------------------------------------
echo "==> Building OpenVPN $OPENVPN_VERSION"
rm -rf "openvpn-$OPENVPN_VERSION"
tar xzf "openvpn-$OPENVPN_VERSION.tar.gz"
(
    cd "openvpn-$OPENVPN_VERSION"
    ./configure \
        --with-crypto-library=openssl \
        OPENSSL_CFLAGS="-I$SSL_PREFIX/include" \
        OPENSSL_LIBS="$SSL_PREFIX/lib/libssl.a $SSL_PREFIX/lib/libcrypto.a" \
        --disable-lzo --disable-lz4 --enable-comp-stub \
        --disable-plugins --disable-plugin-auth-pam --disable-plugin-down-root \
        --disable-dco --disable-unit-tests --disable-debug \
        --disable-shared --enable-static >/dev/null
    make -j"$JOBS" >/dev/null
)

BIN="$WORK/openvpn-$OPENVPN_VERSION/src/openvpn/openvpn"
strip -x "$BIN"

# Refuse a binary that links anything outside the OS.
if otool -L "$BIN" | tail -n +2 | awk '{print $1}' | grep -v -E '^/usr/lib/|^/System/Library/'; then
    echo "error: openvpn links libraries outside the OS (listed above)" >&2
    exit 1
fi

cp "$BIN" "$DEPS/openvpn"
chmod 755 "$DEPS/openvpn"

# License texts travel with the binary (GPL-2.0 for OpenVPN, Apache-2.0 for OpenSSL).
rm -rf "$DEPS/licenses"
mkdir -p "$DEPS/licenses/OpenVPN" "$DEPS/licenses/OpenSSL"
cp "openvpn-$OPENVPN_VERSION/COPYING" "openvpn-$OPENVPN_VERSION/COPYRIGHT.GPL" "$DEPS/licenses/OpenVPN/"
cp "openssl-$OPENSSL_VERSION/LICENSE.txt" "$DEPS/licenses/OpenSSL/" 2>/dev/null \
    || tar xzf "openssl-$OPENSSL_VERSION.tar.gz" -O "openssl-$OPENSSL_VERSION/LICENSE.txt" > "$DEPS/licenses/OpenSSL/LICENSE.txt"
cat > "$DEPS/licenses/SOURCES.txt" <<EOF
WG Client bundles the following programs, built unmodified from these sources
by scripts/build-openvpn.sh in https://github.com/jkbennemann/wg-client:

OpenVPN $OPENVPN_VERSION (GPL-2.0 with the OpenSSL exception)
  $OPENVPN_URL
  sha256 $OPENVPN_SHA256

OpenSSL $OPENSSL_VERSION (Apache-2.0), statically linked into openvpn
  $OPENSSL_URL
  sha256 $OPENSSL_SHA256
EOF

"$DEPS/openvpn" --version | head -1
echo "Done: $DEPS/openvpn"
