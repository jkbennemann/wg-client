import XCTest
@testable import Shared

/// openvpn's "Control Channel:" line (print_details in ssl_openssl.c), as the helper reads it
/// from the management interface.
final class ControlChannelTests: XCTestCase {
    // As the bundled openvpn (OpenSSL 3.5) prints them at verb 3.
    static let classic = "Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 384 bits "
        + "ECsecp384r1, signature: ecdsa-with-SHA384, peer temporary key: 253 bits X25519, peer signing digest/type: "
        + "ecdsa_secp384r1_sha384 ECDSA, key agreement: x25519"
    static let hybrid = "Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 384 bits "
        + "ECsecp384r1, signature: ecdsa-with-SHA384, peer signing digest/type: ecdsa_secp384r1_sha384 ECDSA, "
        + "key agreement: X25519MLKEM768"

    func testClassic() throws {
        let info = try XCTUnwrap(ControlChannelInfo.parse(logMessage: Self.classic))
        XCTAssertEqual(info, ControlChannelInfo(tlsVersion: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", keyAgreement: "x25519"))
        XCTAssertEqual(info.keyExchange, .classic)
    }

    func testHybrid() throws {
        let info = try XCTUnwrap(ControlChannelInfo.parse(logMessage: Self.hybrid))
        XCTAssertEqual(info.keyAgreement, "X25519MLKEM768")
        XCTAssertEqual(info.keyExchange, .postQuantumHybrid)
    }

    func testOtherGroups() {
        func kind(_ group: String) -> ControlChannelInfo.KeyExchange? {
            ControlChannelInfo(keyAgreement: group).keyExchange
        }
        XCTAssertEqual(kind("SecP256r1MLKEM768"), .postQuantumHybrid)
        XCTAssertEqual(kind("SecP384r1MLKEM1024"), .postQuantumHybrid)
        XCTAssertEqual(kind("X25519Kyber768Draft00"), .postQuantumHybrid)
        XCTAssertEqual(kind("MLKEM768"), .postQuantum)
        XCTAssertEqual(kind("secp384r1"), .classic)
        XCTAssertEqual(kind("ffdhe2048"), .classic)
        XCTAssertNil(ControlChannelInfo(tlsVersion: "TLSv1.3").keyExchange)
    }

    func testTLS12AndUnknownGroup() throws {
        let tls12 = try XCTUnwrap(ControlChannelInfo.parse(logMessage:
            "Control Channel: TLSv1.2, cipher TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384, peer certificate: 2048 bits RSA, "
            + "signature: sha256WithRSAEncryption, peer temporary key: 253 bits X25519, key agreement: x25519"))
        XCTAssertEqual(tls12.tlsVersion, "TLSv1.2")
        XCTAssertEqual(tls12.cipher, "ECDHE-RSA-AES256-GCM-SHA384")
        XCTAssertEqual(tls12.keyAgreement, "x25519")

        // OpenSSL could not name the group: unknown, not "(error".
        let unknown = try XCTUnwrap(ControlChannelInfo.parse(logMessage:
            "Control Channel: TLSv1.2, cipher TLSv1.2 AES256-GCM-SHA384, peer certificate: 2048 bits RSA, "
            + "signature: sha256WithRSAEncryption, key agreement: (error fetching group)"))
        XCTAssertNil(unknown.keyAgreement)
        XCTAssertNil(unknown.keyExchange)

        // Builds without the key-agreement part (OpenSSL before 3).
        let older = try XCTUnwrap(ControlChannelInfo.parse(logMessage:
            "Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 2048 bits RSA"))
        XCTAssertNil(older.keyAgreement)
        XCTAssertEqual(older.cipher, "TLS_AES_256_GCM_SHA384")
    }

    func testOtherLinesAreNotIt() {
        XCTAssertNil(ControlChannelInfo.parse(logMessage: "Control Channel: using tls-crypt-v2 key"))
        XCTAssertNil(ControlChannelInfo.parse(logMessage: "Data Channel: cipher 'AES-256-GCM', peer-id: 0"))
        XCTAssertNil(ControlChannelInfo.parse(logMessage: "PUSH: Received control message: 'Control Channel: TLSv1.3'"))
        XCTAssertNil(ControlChannelInfo.parse(logMessage: ""))
    }

    func testStatusFromOlderHelpersDecodes() throws {
        let json = #"{"name":"vpn","peers":[],"kind":"openvpn","server":"198.51.100.7:1194"}"#
        let status = try JSONDecoder().decode(TunnelStatus.self, from: Data(json.utf8))
        XCTAssertNil(status.controlChannel)
        var withChannel = status
        withChannel.controlChannel = ControlChannelInfo(tlsVersion: "TLSv1.3", keyAgreement: "X25519MLKEM768")
        let decoded = try JSONDecoder().decode(TunnelStatus.self, from: JSONEncoder().encode(withChannel))
        XCTAssertEqual(decoded.controlChannel, withChannel.controlChannel)
    }

    func testResponsesFromOlderHelpersDecode() throws {
        let json = #"{"ok":true,"tunnels":[{"name":"a","isActive":false}],"blockOutsideTunnel":true}"#
        let response = try JSONDecoder().decode(IPCResponse.self, from: Data(json.utf8))
        XCTAssertNil(response.autoConnect)
        XCTAssertNil(response.tunnels?.first?.connectsAutomatically)
        XCTAssertNil(response.tunnels?.first?.autoConnectUnavailable)
    }
}
