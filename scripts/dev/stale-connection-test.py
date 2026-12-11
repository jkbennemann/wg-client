#!/usr/bin/env python3
"""Live check of the stale-connection reset against the installed helper.

Activates TUNNEL, opens TCP connections through it to public hosts, then disconnects (or
switches to --switch-to) and reports how long each connection took to fail and with which
error. Afterwards it puts back whatever tunnel was active before, also after an error or
Ctrl-C.

The connections are ones servers keep open while idle, so they are still there at the
teardown: HTTPS after one keep-alive request, and SSH, SMTP and IMAPS after the server's
greeting. Each sits blocked in recv. One more HTTPS connection sends a keep-alive HEAD
request every 250 ms and reads each response. IPv6 is tested only if the tunnel actually
carries IPv6 to the internet; the script says so when it does not.

Runs as you (no sudo); it talks to the helper over /var/run/wg-client.sock with the same
requests the menu-bar app sends: list, status, up, down, and log (read-only, to show the
helper's "Reset N connections" line). It never asks for a tunnel config.

    scripts/dev/stale-connection-test.py "Office"                       # disconnect
    scripts/dev/stale-connection-test.py "Office" --switch-to "Home"    # switch
    scripts/dev/stale-connection-test.py "Office" --switch-to "Home" --threshold 1.5

Exit status: 0 if every connection failed within --threshold seconds of the request,
1 if any took longer or never failed, 2 if the test could not run (fewer than
--min-connections connections were still open at the teardown, for instance).
"""

import argparse
import calendar
import concurrent.futures
import errno
import json
import select
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time

SOCKET_PATH = "/var/run/wg-client.sock"
# Requests this script may send. Never "get": a tunnel config holds its private key.
ALLOWED_COMMANDS = {"hello", "list", "status", "up", "down", "log"}

# (kind, host, port). Servers that keep an idle connection open for well over a minute
# once it is past the handshake (and, for HTTPS, one keep-alive request).
IDLE_TARGETS = [
    ("https", "www.google.com", 443),
    ("https", "www.cloudflare.com", 443),
    ("https", "github.com", 443),
    ("https", "www.apple.com", 443),
    ("https", "www.wikipedia.org", 443),
    ("https", "www.microsoft.com", 443),
    ("ssh", "github.com", 22),
    ("smtp", "smtp.gmail.com", 587),
    ("imaps", "imap.gmail.com", 993),
]
# Tried in order until one keeps its connection open across repeated requests.
WRITER_HOSTS = ["www.google.com", "www.cloudflare.com", "github.com", "www.wikipedia.org"]
# IPv6 destinations used to find out whether the tunnel carries IPv6 at all.
IPV6_PROBES = [("2606:4700:4700::1111", 443), ("2001:4860:4860::8888", 443)]

SETUP_TIMEOUT = 8.0


class HelperError(Exception):
    pass


def helper(cmd, name=None, timeout=60.0):
    if cmd not in ALLOWED_COMMANDS:
        raise ValueError(f"refusing to send {cmd!r}")
    request = {"cmd": cmd}
    if name is not None:
        request["name"] = name
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect(SOCKET_PATH)
        except OSError as e:
            raise HelperError(f"cannot reach the helper at {SOCKET_PATH}: {e}") from e
        s.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    response = json.loads(data.decode() or "{}")
    if not response.get("ok"):
        raise HelperError(f"{cmd} failed: {response.get('error', 'no answer')}")
    return response


def interface_addresses(iface):
    """The addresses on `iface` per ifconfig (readable without root)."""
    try:
        out = subprocess.run(["/sbin/ifconfig", iface], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    addresses = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("inet", "inet6"):
            addresses.add(parts[1].split("%")[0])
    return addresses


def errno_name(code):
    return errno.errorcode.get(code, str(code)) if code else "EOF"


def describe(exc):
    """A short name for how a connection ended."""
    if isinstance(exc, ssl.SSLError) and not exc.errno:
        return f"TLS {exc.reason or type(exc).__name__}"
    if isinstance(exc, OSError) and exc.errno:
        return errno_name(exc.errno)
    if isinstance(exc, socket.timeout):
        return "timeout"
    return type(exc).__name__


def read_http_head(sock):
    """Reads one response to a HEAD request (headers only); returns them lowercased."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("server closed the connection")
        data += chunk
        if len(data) > 65536:
            raise ConnectionError("oversized response")
    head, _, rest = data.partition(b"\r\n\r\n")
    if rest:
        raise ConnectionError("unexpected body after a HEAD response")
    return head.decode("latin-1").lower()


def head_request(host):
    return (f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: stale-connection-test\r\n"
            "Accept: */*\r\nConnection: keep-alive\r\n\r\n").encode()


class Probe(threading.Thread):
    """One TCP connection through the tunnel, waiting for it to fail."""

    def __init__(self, kind, host, port, family, address):
        super().__init__(daemon=True)
        self.kind, self.host, self.port, self.family, self.address = kind, host, port, family, address
        self.sock = None
        self.local = None
        self.outcome = None     # "ECONNRESET", "EOF", ...
        self.at = None          # time.monotonic() of the outcome
        self.stopping = False
        self.requests = 0

    @property
    def family_name(self):
        return "v6" if self.family == socket.AF_INET6 else "v4"

    @property
    def label(self):
        return f"{self.family_name} {self.kind:<6} {self.host}:{self.port}"

    def setup(self):
        """Connects and gets past the handshake, so the server keeps the connection."""
        raw = socket.socket(self.family, socket.SOCK_STREAM)
        raw.settimeout(SETUP_TIMEOUT)
        try:
            raw.connect((self.address, self.port))
            self.local = raw.getsockname()[0].split("%")[0]
            sock = raw
            if self.kind in ("https", "writer", "imaps"):
                sock = ssl.create_default_context().wrap_socket(raw, server_hostname=self.host)
            if self.kind in ("https", "writer"):
                for _ in range(2 if self.kind == "writer" else 1):
                    sock.sendall(head_request(self.host))
                    head = read_http_head(sock)
                    self.requests += 1
                    if "\r\nconnection: close" in head:
                        raise ConnectionError("server closes after each request")
            elif self.kind in ("ssh", "smtp", "imaps"):
                banner = b""
                while b"\n" not in banner:
                    chunk = sock.recv(512)
                    if not chunk:
                        raise ConnectionError("server closed before its greeting")
                    banner += chunk
            sock.settimeout(None)
            self.sock = sock
        except BaseException:
            raw.close()
            raise

    def _record(self, outcome):
        if self.outcome is None and not self.stopping:
            self.outcome, self.at = outcome, time.monotonic()

    def run(self):
        try:
            if self.kind != "writer":
                data = self.sock.recv(1)  # blocks: nothing more comes unless the connection ends
                self._record("EOF" if not data else "data")
                return
            request = head_request(self.host)
            while not self.stopping:
                self.sock.sendall(request)
                read_http_head(self.sock)
                self.requests += 1
                time.sleep(0.25)
        except ConnectionError as e:
            if isinstance(e, OSError) and e.errno:
                self._record(errno_name(e.errno))
            else:
                self._record("EOF")
        except (OSError, ssl.SSLError) as e:
            self._record(describe(e))

    def stop(self):
        self.stopping = True
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()


def resolve(host, port, family):
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    return infos[0][4][0] if infos else None


def check_ipv6(tunnel_addresses, extra_targets):
    """Whether IPv6 connections get through the tunnel; prints what it found."""
    v6 = sorted(a for a in tunnel_addresses if ":" in a)
    if not v6:
        print("IPv6: the tunnel has no IPv6 address; this run covers IPv4 only (IPv6 rests on the lab)")
        return False
    targets = [(h, p) for h, p in extra_targets] or IPV6_PROBES
    failures = []
    for host, port in targets:
        source = None
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u:
                u.connect((host, port))  # sends nothing; shows the source address the Mac picks
                source = u.getsockname()[0].split("%")[0]
        except OSError:
            pass
        start = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=SETUP_TIMEOUT):
                print(f"IPv6: [{host}]:{port} reachable through the tunnel from {source}")
                return True
        except OSError as e:
            failures.append(f"[{host}]:{port} from {source or '?'}: {e.strerror or e} "
                            f"after {time.monotonic() - start:.1f} s")
    print("IPv6: the tunnel has " + ", ".join(v6) + " and the Mac sends IPv6 through it, but no IPv6 "
          "connection gets through (" + "; ".join(failures) + "). The tunnel has no working IPv6 path to "
          "these hosts, so connections over IPv6 cannot be opened at all: this run covers IPv4 only, and "
          "IPv6 rests on the lab (or pass --ipv6-target HOST:PORT for an IPv6 service the tunnel reaches).")
    return False


def open_probes(targets, families, tunnel_addresses):
    """Sets up every probe in parallel; returns those bound to the tunnel."""
    candidates = []
    for family in families:
        for kind, host, port in targets:
            address = resolve(host, port, family)
            if address:
                candidates.append(Probe(kind, host, port, family, address))

    def setup(probe):
        try:
            probe.setup()
            return probe, None
        except (OSError, ssl.SSLError, ConnectionError) as e:
            return probe, describe(e) if not isinstance(e, ConnectionError) or e.errno else str(e)

    probes = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for probe, error in pool.map(setup, candidates):
            if error:
                print(f"  could not open {probe.label}: {error}")
            elif tunnel_addresses and probe.local not in tunnel_addresses:
                print(f"  not using {probe.label}: bound to {probe.local}, not a tunnel address")
                probe.stop()
            else:
                probes.append(probe)
    return probes


def open_writer(family, tunnel_addresses):
    for host in WRITER_HOSTS:
        address = resolve(host, 443, family)
        if not address:
            continue
        probe = Probe("writer", host, 443, family, address)
        try:
            probe.setup()
        except (OSError, ssl.SSLError, ConnectionError) as e:
            print(f"  writer {probe.label} unusable: {e}")
            continue
        if tunnel_addresses and probe.local not in tunnel_addresses:
            probe.stop()
            continue
        return probe
    return None


def wait_for_route(timeout=10.0):
    """The tunnel carries traffic once a TCP connect through it succeeds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        address = resolve("one.one.one.one", 443, socket.AF_INET) or "1.1.1.1"
        try:
            with socket.create_connection((address, 443), timeout=2):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def helper_log_lines(since_epoch):
    """Helper log lines about this run's teardown, from the helper's own log tail."""
    try:
        text = helper("log", timeout=10).get("log", "")
    except (HelperError, OSError, ValueError):
        return []
    keep = ("Reset ", "connections bound to", "connection bound to", "Handover", "is down", "is up on",
            "stopping", "TCP connection list", "lo0 aliases")
    lines = []
    for line in text.splitlines():
        if not line.startswith("[") or "]" not in line:
            continue
        stamp = line[1:line.index("]")]
        try:
            when = calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))  # the helper logs UTC
        except ValueError:
            continue
        if when >= since_epoch - 1 and any(k in line for k in keep):
            lines.append(line)
    return lines


def restore(previous):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        active = helper("list", timeout=10).get("activeTunnel")
        if previous is None:
            if active:
                print(f"Restoring: disconnecting {active} (no tunnel was active before)")
                helper("down", timeout=60)
            else:
                print("Restoring: nothing to do (no tunnel was active before, none is now)")
        elif active != previous:
            print(f"Restoring: activating {previous} again")
            helper("up", previous, timeout=90)
        else:
            print(f"Restoring: {previous} is active, as before")
    except (HelperError, OSError, ValueError) as e:
        print(f"Could not restore the previous state ({previous or 'no tunnel'}): {e}", file=sys.stderr)


def host_port(text):
    host, _, port = text.rpartition(":")
    return host.strip("[]"), int(port)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("tunnel", help="tunnel to activate and then tear down")
    parser.add_argument("--switch-to", metavar="NAME", help="switch to this tunnel instead of disconnecting")
    parser.add_argument("--threshold", type=float, default=2.0, help="seconds a connection may take to fail (2)")
    parser.add_argument("--max-wait", type=float, default=15.0, help="seconds to wait for all connections (15)")
    parser.add_argument("--min-connections", type=int, default=3,
                        help="connections that must still be open at the teardown (3)")
    parser.add_argument("--ipv6-target", action="append", type=host_port, default=[], metavar="HOST:PORT",
                        help="an IPv6 TCP service the tunnel reaches (idle connection; repeatable)")
    parser.add_argument("--no-ipv6", action="store_true")
    args = parser.parse_args()

    def on_term(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)

    try:
        listing = helper("list", timeout=10)
    except HelperError as e:
        print(e, file=sys.stderr)
        return 2
    names = {t["name"] for t in listing.get("tunnels") or []}
    for name in [args.tunnel] + ([args.switch_to] if args.switch_to else []):
        if name not in names:
            print(f"No tunnel named {name!r}. Tunnels: {', '.join(sorted(names)) or 'none'}", file=sys.stderr)
            return 2
    previous = listing.get("activeTunnel")
    print(f"Active before the test: {previous or 'none'}")

    probes = []
    status = 2
    started = time.time()
    try:
        if previous == args.tunnel:
            print(f"{args.tunnel} is already active: testing it as it is; it will be active again afterwards")
        else:
            print(f"Activating {args.tunnel}…")
            helper("up", args.tunnel, timeout=90)
        if not wait_for_route():
            print("The tunnel does not carry traffic (no TCP connection got through in 10 s)", file=sys.stderr)
            return 2
        info = helper("status", timeout=10).get("status") or {}
        iface = info.get("interfaceName")
        tunnel_addresses = {a for a in (interface_addresses(iface) if iface else set()) if not a.startswith("fe80:")}
        print(f"{args.tunnel} is up on {iface or '?'} with {', '.join(sorted(tunnel_addresses)) or 'unknown addresses'}")

        families = [socket.AF_INET]
        v6_targets = []
        if not args.no_ipv6 and check_ipv6(tunnel_addresses, args.ipv6_target):
            families.append(socket.AF_INET6)
            v6_targets = [("tcp", h, p) for h, p in args.ipv6_target]

        print("Opening connections…")
        probes = open_probes(IDLE_TARGETS, families, tunnel_addresses)
        if v6_targets:
            probes += open_probes(v6_targets, [socket.AF_INET6], tunnel_addresses)
        for family in families:
            writer = open_writer(family, tunnel_addresses)
            if writer:
                probes.append(writer)
            else:
                print(f"  no {'v6' if family == socket.AF_INET6 else 'v4'} writer: every candidate closed or failed")
        for probe in probes:
            probe.start()

        # Let the writers run a few rounds, then count what is still open right before the teardown.
        time.sleep(2.0)
        for probe in [p for p in probes if p.outcome]:
            print(f"  ended before the teardown, not counted: {probe.label} ({probe.outcome})")
        probes = [p for p in probes if not p.outcome]
        print(f"{len(probes)} connections open at the teardown:")
        for p in probes:
            extra = f", {p.requests} requests so far" if p.kind == "writer" else ""
            print(f"  {p.label} from {p.local}{extra}")
        if len(probes) < args.min_connections:
            print(f"Fewer than {args.min_connections} connections survived until the teardown; not a meaningful "
                  "test. Nothing was torn down.", file=sys.stderr)
            return 2

        action = f"switch to {args.switch_to}" if args.switch_to else "disconnect"
        print(f"\nRequesting {action}…")
        t0 = time.monotonic()
        if args.switch_to:
            helper("up", args.switch_to, timeout=90)
        else:
            helper("down", timeout=60)
        t_reply = time.monotonic()
        print(f"The helper replied after {(t_reply - t0) * 1000:.0f} ms")

        deadline = t0 + args.max_wait
        while time.monotonic() < deadline and any(p.outcome is None for p in probes):
            time.sleep(0.01)

        print(f"\n{'connection':<40} {'local address':<16} {'outcome':<18} {'after request':>14}  verdict")
        failed = 0
        for p in probes:
            if p.outcome is None:
                outcome, after, verdict = "none", f">{args.max_wait:.0f} s", "FAIL (still open)"
                failed += 1
            else:
                ms = (p.at - t0) * 1000
                outcome, after = p.outcome, f"{ms:.0f} ms"
                if ms > args.threshold * 1000:
                    verdict = f"FAIL (> {args.threshold:g} s)"
                    failed += 1
                else:
                    verdict = "ok"
            print(f"{p.label:<40} {p.local:<16} {outcome:<18} {after:>14}  {verdict}")

        # The point of failing fast: a new connection works right away.
        print("\nNew connections after the teardown:")
        for family in families:
            fam = "v6" if family == socket.AF_INET6 else "v4"
            address = resolve(WRITER_HOSTS[0], 443, family)
            if not address:
                continue
            start = time.monotonic()
            try:
                with socket.socket(family, socket.SOCK_STREAM) as s:
                    s.settimeout(5)
                    s.connect((address, 443))
                    print(f"  {fam} {WRITER_HOSTS[0]}:443 connected in {(time.monotonic() - start) * 1000:.0f} ms "
                          f"from {s.getsockname()[0]}")
            except OSError as e:
                print(f"  {fam} {WRITER_HOSTS[0]}:443 failed after {(time.monotonic() - start) * 1000:.0f} ms: {e}")

        lines = helper_log_lines(started)
        if lines:
            print("\nHelper log:")
            for line in lines:
                print("  " + line)

        status = 1 if failed else 0
        covered = "IPv4 and IPv6" if socket.AF_INET6 in families else "IPv4 only"
        print(f"\n{'PASS' if not failed else 'FAIL'}: {len(probes) - failed} of {len(probes)} connections failed "
              f"within {args.threshold:g} s of the {action} request ({covered})")
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        status = 2
    except HelperError as e:
        print(e, file=sys.stderr)
        status = 2
    finally:
        for probe in probes:
            probe.stop()
        restore(previous)
    return status


if __name__ == "__main__":
    sys.exit(main())
