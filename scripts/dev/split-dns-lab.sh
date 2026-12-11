#!/bin/bash
# Lab check for split DNS on this Mac (needs root; run with sudo).
#
# Writes the same kind of entity the helper's SupplementalDNS does — a DNS dictionary
# with ServerAddresses, SupplementalMatchDomains and SupplementalMatchDomainsNoSearch
# under a service ID no network service uses, here
# State:/Network/Service/wg-client-split-dns-lab/DNS — then shows:
#   1. whether configd turns it into a resolver for the domain (scutil --dns),
#   2. that the domain is not added to the search list,
#   3. which server lookups in and outside the domain are sent to (tcpdump on port 53),
# and removes the entity again, on any exit. Nothing else is changed: the helper's own
# key, the network services and any running tunnel are left alone.
#
# Usage: sudo scripts/dev/split-dns-lab.sh [domain] [dns-server]
#        defaults: example.com, 9.9.9.9 (pick a server your Mac does not already use)
set -u

domain="${1:-example.com}"
server="${2:-9.9.9.9}"
key="State:/Network/Service/wg-client-split-dns-lab/DNS"
other="example.org"
[ "$domain" = "$other" ] && other="example.net"

if [ "$(id -u)" != 0 ]; then
    echo "Run with sudo: writing the SystemConfiguration dynamic store needs root." >&2
    exit 1
fi

capture="$(mktemp -t wg-split-dns-lab)"
tcpdump_pid=""
cleanup() {
    [ -n "$tcpdump_pid" ] && kill "$tcpdump_pid" 2>/dev/null
    printf 'remove %s\n' "$key" | /usr/sbin/scutil
    rm -f "$capture"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

section() { printf '\n=== %s ===\n' "$*"; }
# getaddrinfo through mDNSResponder, as apps resolve; at most 8 s.
resolve() {
    /usr/bin/perl -e 'alarm shift; exec @ARGV' 8 /usr/bin/dscacheutil -q host -a name "$1"
    echo "(dscacheutil exit $?)"
}
resolvers_for() {
    /usr/sbin/scutil --dns | /usr/bin/awk -v d="$1" 'BEGIN { RS = "" }
        /^DNS configuration \(for scoped/ { exit }
        { for (i = 1; i <= NF; i++) if ($i == "domain" && $(i + 2) == d) { print; print ""; next } }'
}

section "System"
sw_vers
section "Resolver #1 before (default resolver, its search list)"
/usr/sbin/scutil --dns | /usr/bin/awk 'BEGIN { RS = "" } /resolver #1/ { print; exit }'
section "Resolvers for $domain before"
resolvers_for "$domain" | grep . || echo "(none)"
if printf 'show State:/Network/Service/wg-client-split-dns/DNS\n' | /usr/sbin/scutil | grep -q ServerAddresses; then
    echo "Note: the helper's own split DNS entity is present (a tunnel with split DNS is up)."
fi

section "Writing $key"
/usr/sbin/scutil <<EOF
d.init
d.add ServerAddresses * $server
d.add SupplementalMatchDomains * $domain
d.add SupplementalMatchDomainsNoSearch # 1
set $key
EOF
printf 'show %s\n' "$key" | /usr/sbin/scutil
sleep 2

section "Resolvers for $domain now (expect one with nameserver $server)"
found="$(resolvers_for "$domain")"
if [ -n "$found" ]; then echo "$found"; else echo "(none) -> configd did NOT pick up the entity"; fi
section "Resolver #1 now (expect $domain NOT in its search domains)"
/usr/sbin/scutil --dns | /usr/bin/awk 'BEGIN { RS = "" } /resolver #1/ { print; exit }'

section "Where lookups go"
in_name="wgclient-lab-$RANDOM$RANDOM.$domain"
out_name="wgclient-lab-$RANDOM$RANDOM.$other"
/usr/sbin/tcpdump -n -l -i any "port 53 and host $server" >"$capture" 2>&1 &
tcpdump_pid=$!
sleep 1
if ! kill -0 "$tcpdump_pid" 2>/dev/null; then
    /usr/sbin/tcpdump -n -l -i pktap "port 53 and host $server" >"$capture" 2>&1 &
    tcpdump_pid=$!
    sleep 1
fi
echo "Inside the domain:  $in_name"
resolve "$in_name"
echo "Outside the domain: $out_name"
resolve "$out_name"
sleep 1
kill "$tcpdump_pid" 2>/dev/null
wait "$tcpdump_pid" 2>/dev/null
tcpdump_pid=""
echo "--- packets to/from $server port 53 ---"
cat "$capture"
echo "--- verdict ---"
grep -q "${in_name%%.*}" "$capture" && echo "PASS: the lookup inside $domain went to $server" \
    || echo "FAIL: no lookup for $in_name to $server was seen"
grep -q "${out_name%%.*}" "$capture" && echo "FAIL: the lookup outside $domain also went to $server" \
    || echo "PASS: the lookup outside $domain did not go to $server"

section "Removing $key"
printf 'remove %s\n' "$key" | /usr/sbin/scutil
sleep 2
resolvers_for "$domain" | grep -q "$server" && echo "FAIL: a resolver with $server is still there" \
    || echo "PASS: the resolver for $domain is gone"
