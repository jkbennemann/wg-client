import XCTest
@testable import Shared

/// Policy and parsing checks for .ovpn configs. The helper runs openvpn as root, so what
/// `OpenVPNConfig` lets through (and what `runtimeConfig()` writes back) is a security
/// boundary: every case here is either a config that must work or an attempt to get a
/// script, plugin or file reference past it.
final class OpenVPNConfigTests: XCTestCase {
    private var failures: [String] = []

    private func check(_ ok: Bool, _ label: String) {
        if !ok { failures.append(label) }
    }

    private func rejects(_ text: String, _ label: String, contains: String? = nil) {
        do {
            _ = try OpenVPNConfig.parse(text)
            check(false, "rejects: \(label) (was accepted)")
        } catch {
            let message = error.localizedDescription
            check(contains.map { message.contains($0) } ?? true, "rejects: \(label) → \(message)")
        }
    }

    func testPolicy() throws {
        let pem = { (tag: String, kind: String) in "<\(tag)>\n-----BEGIN \(kind)-----\nMIIBszCCAVmgAwIBAgIUQ0FBQUFB\nQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n-----END \(kind)-----\n</\(tag)>" }
        let base = """
        # vpn.example access VPN — test. Keep this file private.
        client
        dev tun
        proto udp
        remote vpn.example.test 1194
        nobind
        persist-key
        persist-tun
        remote-cert-tls server
        verify-x509-name vpn.example.test name
        tls-version-min 1.2
        data-ciphers AES-256-GCM:CHACHA20-POLY1305
        auth-nocache
        verb 3
        \(pem("ca", "CERTIFICATE"))
        \(pem("cert", "CERTIFICATE"))
        \(pem("key", "PRIVATE KEY"))
        \(pem("tls-crypt-v2", "OpenVPN tls-crypt-v2 client key"))
        """
        do {
            let c = try OpenVPNConfig.parse(base)
            check(c.remotes == [.init(host: "vpn.example.test", port: 1194, proto: nil)], "remote parsed")
            check(c.embedded == ["ca", "cert", "key", "tls-crypt-v2"], "embedded blocks \(c.embedded)")
            check(c.warnings.isEmpty, "no warnings \(c.warnings)")
            check(c.serverName == "vpn.example.test", "server name")
            check(c.dataCiphers == ["AES-256-GCM", "CHACHA20-POLY1305"], "ciphers")
            let rt = try c.runtimeConfig()
            let again = try OpenVPNConfig.parse(rt)
            check(try again.runtimeConfig() == rt, "runtime config is a fixed point")
            check(rt.contains("-----BEGIN PRIVATE KEY-----"), "key block kept")
            check(!rt.contains("Keep this file private"), "comments dropped")
            } catch { check(false, "base parse: \(error)") }

        // CRLF + BOM
        check((try? OpenVPNConfig.parse("\u{FEFF}" + base.replacingOccurrences(of: "\n", with: "\r\n"))) != nil, "CRLF + BOM accepted")

        // Dropped with warning, absent from runtime
        let dropped = base + "\nscript-security 2\nup /tmp/evil.sh\ndown \"/tmp/evil 2.sh\"\nroute-up /x\nplugin /x.so\nlog /etc/passwd\nstatus /etc/x 1\nuser nobody\ngroup nogroup\nsetenv opt up /tmp/evil\nsetenv DYLD_INSERT_LIBRARIES /tmp/x.dylib\nmanagement 127.0.0.1 7505\nblock-outside-dns\nsetenv opt block-outside-dns\nverb 11\n"
        do {
            let c = try OpenVPNConfig.parse(dropped)
            let rt = try c.runtimeConfig()
            for bad in ["evil", "/x", "passwd", "nobody", "DYLD", "management", "script-security", "plugin", "block-outside-dns", "verb 11"] {
                check(!rt.contains(bad), "runtime lacks \(bad)")
            }
            check(rt.contains("verb 4"), "verb clamped to 4")
            check(c.warnings.count >= 12, "warnings: \(c.warnings.count)")
        } catch { check(false, "dropped parse: \(error)") }

        rejects(base + "\nca /etc/ssl/cert.pem\n", "file ca", contains: "points to a file")
        rejects(base + "\ntls-auth ta.key 1\n", "file tls-auth")
        rejects(base + "\nconfig /tmp/other.ovpn\n", "include")
        rejects(base + "\ntls-verify /tmp/v.sh\n", "tls-verify")
        // Credentials entered when connecting are fine (CredentialPolicyTests); files are not.
        check((try? OpenVPNConfig.parse(base + "\nauth-user-pass\n")) != nil, "interactive auth accepted")
        rejects(base + "\nauth-user-pass /tmp/creds\n", "auth file", contains: "points to a file")
        rejects(base + "\naskpass /tmp/pass\n", "askpass file", contains: "points to a file")
        rejects(base + "\nfrobnicate 1\n", "unknown option", contains: "Unsupported")
        rejects(base.replacingOccurrences(of: "dev tun", with: "dev tap"), "tap", contains: "routed")
        rejects(base + "\n<up>\n/tmp/x\n</up>\n", "inline up block")
        rejects(base + "\n<ca>\nAAAA</ca> up /tmp/x\n</ca>\n", "< inside block")
        rejects(base + "\n<ca>\nAAAA\n", "unclosed block")
        rejects(base + "\nprovider legacy\n", "providers")
        rejects(base + "\nremote \"unterminated\n", "unterminated quote")
        rejects(base + "\nremote a\\x\n", "bad backslash")
        rejects(base + "\nsetenv opt tls-verify /x\n", "optional tls-verify")
        rejects(base + "\nsetenv opt ca /etc/x\n", "optional file ca")
        rejects(base.replacingOccurrences(of: "client\n", with: ""), "no client", contains: "client")
        rejects("client\ndev tun\n", "no remote", contains: "remote")
        rejects(base + "\nremote " + String(repeating: "a", count: 300) + "\n", "overlong line", contains: "too long")
        rejects(base + "\n<connection>\nremote x 1\n<ca>\n</connection>\n", "nested block in connection")

        // Comments, quoting, --prefix, connection blocks, ignore-unknown-option, routes, dns
        let fancy = base + """

        --remote-random
        remote "second host.test" 443 tcp  # trailing comment
        remote third.test 1195 ;another
        route 10.10.0.0 255.255.0.0
        route-ipv6 fd00:10::/64
        dhcp-option DNS 10.10.0.53
        dhcp-option DOMAIN lab.test
        ignore-unknown-option weird-thing
        weird-thing 1 2 3
        <connection>
        remote conn.test 1196 udp
        connect-timeout 5
        </connection>
        pull-filter ignore "route-ipv6"
        """
        do {
            let c = try OpenVPNConfig.parse(fancy)
            check(c.remotes.map(\.host) == ["vpn.example.test", "second host.test", "third.test", "conn.test"], "remotes \(c.remotes.map(\.host))")
            check(c.routes == ["10.10.0.0/16", "fd00:10::/64"], "routes \(c.routes)")
            check(c.dns == ["10.10.0.53", "lab.test"], "dns \(c.dns)")
            let rt = try c.runtimeConfig()
            check(rt.contains("remote \"second host.test\" 443 tcp"), "quoted host re-quoted")
            check(rt.contains("<connection>\nremote conn.test 1196 udp\nconnect-timeout 5\n</connection>"), "connection block kept")
            check(!rt.contains("weird-thing"), "ignorable unknown dropped")
            check(rt.contains("remote-random"), "--prefix stripped")
        } catch { check(false, "fancy parse: \(error)") }

        // Tokenizer edge cases match openvpn's parse_line
        check((try? OpenVPNConfig.tokenize("a 'b c' \"d \\\" e\" f\\ g #x", lineNumber: 1)) == ["a", "b c", "d \" e", "f g"], "tokenizer quoting")
        check((try? OpenVPNConfig.tokenize("remote ho#st", lineNumber: 1)) == ["remote", "ho#st"], "# inside token is literal")
        check(OpenVPNConfig.quote("a\"b\\c d") == "\"a\\\"b\\\\c d\"", "quote escapes")

        // Kind detection
        check(TunnelKind.detect(fileName: "x.ovpn", text: "") == .openvpn, "detect .ovpn")
        check(TunnelKind.detect(fileName: "x.conf", text: "[Interface]\nPrivateKey = x") == .wireguard, "detect wg .conf")
        check(TunnelKind.detect(fileName: "x.conf", text: base) == .openvpn, "detect openvpn .conf")
        check(TunnelConfig.sanitizeName("rt_amber.ovpn") == "rt_amber", "sanitize .ovpn")

        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
    }
}
