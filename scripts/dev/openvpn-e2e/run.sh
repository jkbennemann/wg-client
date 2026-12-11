#!/bin/bash
# End-to-end test of the helper's OpenVPN credential handling against real openvpn
# processes, without root: client and server run with `--dev null` on localhost, so the
# whole TLS handshake and login happen, but no interface, route or DNS is touched.
#
# It makes a throwaway PKI in a temporary directory (deleted on exit, never committed),
# starts a test server that checks usernames, passwords and challenges with a script,
# then runs OpenVPNE2ETests (Tests/HelperTests), which drive the helper's own code:
# OpenVPNConfig's runtime config, OpenVPN.arguments/awaitConnection and the
# OpenVPNManagement client that answers openvpn's questions.
#
# Usage: scripts/dev/openvpn-e2e/run.sh [path/to/openvpn]
#        (default: dist/deps/openvpn, as built by scripts/build-openvpn.sh)
#        WG_E2E_KEEP=1 keeps the temporary directory (keys, logs) for a look afterwards.
#
# The server side uses `auth-user-pass-verify … via-env` with `script-security 3`: that is
# the TEST SERVER only. The client configs go through the same policy as any import.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../../.." && pwd)"
openvpn="${1:-$repo/dist/deps/openvpn}"
[ -x "$openvpn" ] || { echo "openvpn not found at $openvpn (pass its path)" >&2; exit 2; }
# LibreSSL's default EC keys use explicit curve parameters, which OpenSSL 3.5 (inside the
# bundled openvpn) rejects; RSA keys work with both.
openssl=/usr/bin/openssl

work="$(mktemp -d "${TMPDIR:-/tmp}/wg-ovpn-e2e.XXXXXX")"
server_pid=""
cleanup() {
    [ -n "$server_pid" ] && kill "$server_pid" 2>/dev/null || true
    # Client processes a failed test may have left behind.
    pkill -f "$work/" 2>/dev/null || true
    if [ -n "${WG_E2E_KEEP:-}" ]; then echo "Kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT INT TERM

cd "$work"
cat > ext.cnf <<'CNF'
[srv]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
[cli]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
CNF
{
    $openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=WG Client E2E CA"
    for who in server client; do
        $openssl req -newkey rsa:2048 -nodes -keyout "$who.key" -out "$who.csr" -subj "/CN=e2e-$who"
        $openssl x509 -req -in "$who.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
            -extfile ext.cnf -extensions "$([ $who = server ] && echo srv || echo cli)" -out "$who.crt"
    done
    # The client key once more, encrypted: PKCS#8 ("BEGIN ENCRYPTED PRIVATE KEY") and the
    # traditional PEM form ("Proc-Type: 4,ENCRYPTED").
    $openssl pkcs8 -topk8 -in client.key -v2 aes-256-cbc -passout "pass:key pass phrase" -out client-pkcs8.key
    $openssl rsa -in client.key -aes256 -passout "pass:key pass phrase" -out client-traditional.key
} >"$work/pki.log" 2>&1 || { cat "$work/pki.log" >&2; exit 1; }

# The test server's login check (via-env: $username, $password).
cat > verify.sh <<'SH'
#!/bin/sh
field() { printf '%s' "$password" | cut -d: -f"$1" | /usr/bin/base64 -D; }
case "$username" in
alice)
    # Quotes, a backslash and spaces: what the management protocol must carry intact.
    [ "$password" = 'correct "horse" \ battery' ] && exit 0 ;;
carol)
    # static-challenge, SCRV1:<base64 password>:<base64 response>
    case "$password" in SCRV1:*)
        [ "$(field 2)" = "carol pass" ] && [ "$(field 3)" = "424242" ] && exit 0 ;;
    esac ;;
dave)
    # static-challenge … concat: password and response run together
    [ "$password" = "dave pass987654" ] && exit 0 ;;
bob)
    # Dynamic challenge (CRV1): the right password earns a question, its answer a login.
    if [ "$password" = "bob pass" ]; then
        printf 'CRV1:R,E:e2e-state-1:%s:Enter the code from your token' "$(printf bob | /usr/bin/base64)" \
            > "$auth_failed_reason_file"
        exit 1
    fi
    [ "$password" = "CRV1::e2e-state-1::777888" ] && exit 0 ;;
mallory)
    # A hostile server: its challenge names a username far past what one management
    # command line carries, ending in a command of its own.
    if [ "$password" = "mallory pass" ]; then
        name="$(printf '%0300d' 0 | tr 0 A) verb 11 ;"
        printf 'CRV1:R,E:e2e-state-2:%s:Enter the code' "$(printf '%s' "$name" | /usr/bin/base64)" \
            > "$auth_failed_reason_file"
    fi ;;
esac
exit 1
SH
chmod 755 verify.sh

port=$((20000 + RANDOM % 20000))
cat > server.conf <<CONF
dev null
proto udp
local 127.0.0.1
port $port
topology subnet
server 10.99.0.0 255.255.255.0
ca ca.crt
cert server.crt
key server.key
dh none
duplicate-cn
script-security 3
auth-user-pass-verify $work/verify.sh via-env
tmp-dir $work
push "route 10.88.0.0 255.255.0.0"
push "dns server 1 address 10.99.0.53"
push "dns server 1 resolve-domains corp.e2e.test lab.e2e.test"
push "dns search-domains corp.e2e.test"
verb 3
CONF
"$openvpn" --config server.conf --cd "$work" > server.log 2>&1 &
server_pid=$!
for _ in $(seq 100); do
    grep -q "Initialization Sequence Completed" server.log 2>/dev/null && break
    kill -0 "$server_pid" 2>/dev/null || { cat server.log >&2; exit 1; }
    sleep 0.1
done
grep -q "Initialization Sequence Completed" server.log || { echo "server did not start" >&2; cat server.log >&2; exit 1; }
echo "Test server up on 127.0.0.1:$port (pid $server_pid), files in $work"

cd "$repo"
status=0
WG_E2E_DIR="$work" WG_E2E_OPENVPN="$openvpn" WG_E2E_PORT="$port" \
    swift test --filter OpenVPNE2ETests || status=$?
if [ $status -ne 0 ]; then
    echo "--- server log (tail) ---" >&2
    tail -40 "$work/server.log" >&2
fi
exit $status
