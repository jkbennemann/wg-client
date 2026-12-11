import Darwin
import XCTest
@testable import wireguard_client_helper

/// The parts of `StaleConnections` that need no root: address handling, PCB-list parsing and
/// selection, and the reset segments. Expected packets were computed independently (Python's
/// struct module and a separate RFC 1071 implementation), not with the code under test.
final class StaleConnectionsTests: XCTestCase {
    typealias Address = StaleConnections.Address
    typealias Connection = StaleConnections.Connection
    typealias TCPState = StaleConnections.TCPState

    private func address(_ text: String) -> Address {
        guard let address = Address(text) else {
            XCTFail("not an address: \(text)")
            return Address(bytes: [0, 0, 0, 0])!
        }
        return address
    }

    private func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Addresses

    func testAddressFormsNormalizeToTheSameAddress() {
        XCTAssertEqual(Address("10.254.0.3/32"), Address("10.254.0.3"))
        XCTAssertEqual(Address("10.8.0.6 255.255.255.0"), Address("10.8.0.6"))  // OpenVPN without topology subnet
        XCTAssertEqual(Address("fd00::3/128"), Address("fd00:0:0:0::3"))
        XCTAssertEqual(Address("FD00::3/64"), Address("fd00::3"))
        XCTAssertEqual(Address(" 10.254.0.3/32 ")?.description, "10.254.0.3")
        XCTAssertEqual(Address("fd00:0000::0003")?.description, "fd00::3")
        XCTAssertEqual(Address("10.254.0.3")?.bytes, [10, 254, 0, 3])
        XCTAssertNil(Address("10.254.0"))
        XCTAssertNil(Address("utun4"))
        XCTAssertNil(Address(""))
    }

    func testOnlyTunnelAddressesAreKept() {
        let kept = StaleConnections.normalize([
            "10.254.0.3/32", "fd00::3/128", "10.254.0.3", "fd00:0::3",   // duplicates in other forms
            "127.0.0.1", "::1", "0.0.0.0", "::", "169.254.1.1", "fe80::1", "ff02::1", "224.0.0.251",
            "::ffff:10.0.0.1", "garbage", "192.0.2.10/24",
        ])
        XCTAssertEqual(kept.map(\.description), ["10.254.0.3", "fd00::3", "192.0.2.10"])
    }

    // MARK: - Checksums and packets

    func testChecksumMatchesTheTextbookIPv4Header() {
        let header: [UInt8] = [0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00,
                               0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7]
        XCTAssertEqual(StaleConnections.checksum(header), 0xb861)
        XCTAssertEqual(StaleConnections.checksum([0x01]), ~UInt16(0x0100))  // odd length pads with zero
    }

    private func established(local: String, localPort: UInt16, remote: String, remotePort: UInt16,
                             receiveNext: UInt32, lastAckSent: UInt32? = nil) -> Connection {
        Connection(local: address(local), localPort: localPort, remote: address(remote), remotePort: remotePort,
                   state: TCPState.established, receiveNext: receiveNext, lastAckSent: lastAckSent ?? receiveNext,
                   sendMax: 999, initialSend: 1, generation: 1)
    }

    func testIPv4ResetMatchesIndependentlyBuiltPacket() {
        let connection = established(local: "10.254.0.3", localPort: 51234, remote: "203.0.113.7", remotePort: 443,
                                     receiveNext: 0x1234_5678)
        let segments = StaleConnections.resetSegments(for: connection)
        XCTAssertEqual(segments.count, 1)
        let packet = StaleConnections.ipv4Packet(source: connection.remote, destination: connection.local, payload: segments[0])
        XCTAssertEqual(hex(packet), "45000028000040004006f3c7cb0071070afe000301bbc822123456780000000050040000364e0000")
        // Both checksums verify: the sum over a correct header (with pseudo header) is zero.
        XCTAssertEqual(StaleConnections.checksum(Array(packet[0..<20])), 0)
    }

    func testIPv4RawSocketLayoutSwapsOnlyLengthAndOffset() {
        let connection = established(local: "10.254.0.3", localPort: 51234, remote: "203.0.113.7", remotePort: 443,
                                     receiveNext: 0x1234_5678)
        let segment = StaleConnections.resetSegments(for: connection)[0]
        let wire = StaleConnections.ipv4Packet(source: connection.remote, destination: connection.local, payload: segment)
        let raw = StaleConnections.ipv4Packet(source: connection.remote, destination: connection.local, payload: segment,
                                              rawSocketLayout: true)
        XCTAssertEqual(Array(raw[2..<4]), withUnsafeBytes(of: UInt16(40)) { Array($0) })
        XCTAssertEqual(Array(raw[6..<8]), withUnsafeBytes(of: UInt16(0x4000)) { Array($0) })
        // Everything else, the header checksum included, is as on the wire.
        for index in raw.indices where !(2..<4).contains(index) && !(6..<8).contains(index) {
            XCTAssertEqual(raw[index], wire[index], "byte \(index)")
        }
    }

    func testSynSentGetsResetAckForItsSyn() {
        var connection = established(local: "10.254.0.3", localPort: 51234, remote: "203.0.113.7", remotePort: 443,
                                     receiveNext: 0)
        connection.state = TCPState.synSent
        connection.initialSend = 0x0102_0303
        connection.sendMax = 0x0102_0304
        let segments = StaleConnections.resetSegments(for: connection)
        XCTAssertEqual(segments.count, 1)
        let packet = StaleConnections.ipv4Packet(source: connection.remote, destination: connection.local, payload: segments[0])
        XCTAssertEqual(hex(packet), "45000028000040004006f3c7cb0071070afe000301bbc8220000000001020304501400009ae40000")

        // The SYN never went out (snd_max still at iss): acknowledge iss + 1 all the same.
        connection.sendMax = connection.initialSend
        let ack = Array(StaleConnections.resetSegments(for: connection)[0][8..<12])
        XCTAssertEqual(ack, [0x01, 0x02, 0x03, 0x04])
    }

    func testIPv6ResetMatchesIndependentlyBuiltPacket() {
        let connection = established(local: "fd00::3", localPort: 51234, remote: "2001:db8::1", remotePort: 443,
                                     receiveNext: 0xdead_beef)
        let segments = StaleConnections.resetSegments(for: connection)
        XCTAssertEqual(segments.count, 1)
        let packet = StaleConnections.ipv6Packet(source: connection.remote, destination: connection.local, payload: segments[0])
        XCTAssertEqual(hex(packet), "600000000014064020010db8000000000000000000000001fd00000000000000"
            + "000000000000000301bbc822deadbeef00000000500400001da80000")
    }

    func testPendingDelayedAckGetsBothSequenceNumbers() {
        let connection = established(local: "10.254.0.3", localPort: 51234, remote: "203.0.113.7", remotePort: 443,
                                     receiveNext: 5000, lastAckSent: 4000)
        let sequences = StaleConnections.resetSegments(for: connection).map { segment in
            segment[4..<8].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }
        XCTAssertEqual(sequences, [4000, 5000])  // last_ack_sent first: that is what XNU checks
    }

    func testIoctlNumbersMatchTheSDKMacros() {
        // Values printed by a C program from <net/bpf.h> on macOS (arm64 and x86_64 alike).
        XCTAssertEqual(StaleConnections.IOCtl.bpfSetFilter, 0x8010_4267)      // BIOCSETF
        XCTAssertEqual(StaleConnections.IOCtl.bpfSetInterface, 0x8020_426c)   // BIOCSETIF
        XCTAssertEqual(StaleConnections.IOCtl.bpfSetHeaderComplete, 0x8004_4275)  // BIOCSHDRCMPLT
    }

    // MARK: - PCB list

    private func record(local: String, localPort: UInt16, remote: String, remotePort: UInt16,
                        state: Int32, generation: UInt64, receiveNext: UInt32 = 7) -> xtcpcb64 {
        var record = xtcpcb64()
        record.xt_len = UInt32(MemoryLayout<xtcpcb64>.size)
        record.xt_inpcb.inp_lport = localPort.bigEndian
        record.xt_inpcb.inp_fport = remotePort.bigEndian
        record.xt_inpcb.inp_gencnt = generation
        let l = address(local), r = address(remote)
        if l.isV6 {
            record.xt_inpcb.inp_vflag = 0x2
            withUnsafeMutableBytes(of: &record.xt_inpcb.inp_dependladdr.inp6_local) { $0.copyBytes(from: l.bytes) }
            withUnsafeMutableBytes(of: &record.xt_inpcb.inp_dependfaddr.inp6_foreign) { $0.copyBytes(from: r.bytes) }
        } else {
            record.xt_inpcb.inp_vflag = 0x1
            withUnsafeMutableBytes(of: &record.xt_inpcb.inp_dependladdr.inp46_local.ia46_addr4) { $0.copyBytes(from: l.bytes) }
            withUnsafeMutableBytes(of: &record.xt_inpcb.inp_dependfaddr.inp46_foreign.ia46_addr4) { $0.copyBytes(from: r.bytes) }
        }
        record.t_state = state
        record.rcv_nxt = receiveNext
        record.last_ack_sent = receiveNext
        record.snd_max = 100
        record.iss = 99
        return record
    }

    /// A buffer laid out like the sysctl's: header, records, closing header.
    private func pcbBuffer(_ records: [xtcpcb64], generation: UInt64) -> [UInt8] {
        var header = xinpgen()
        header.xig_len = UInt32(MemoryLayout<xinpgen>.size)
        header.xig_count = UInt32(records.count)
        header.xig_gen = generation
        var bytes = withUnsafeBytes(of: header) { Array($0) }
        for record in records {
            bytes += withUnsafeBytes(of: record) { Array($0) }
        }
        return bytes + withUnsafeBytes(of: header) { Array($0) }
    }

    func testParsesSyntheticPCBList() throws {
        let buffer = pcbBuffer([
            record(local: "10.254.0.3", localPort: 50000, remote: "203.0.113.7", remotePort: 443,
                   state: TCPState.established, generation: 10, receiveNext: 0xabcd_ef01),
            record(local: "fd00::3", localPort: 50001, remote: "2001:db8::1", remotePort: 8443,
                   state: TCPState.synSent, generation: 11),
        ], generation: 42)
        let list = try XCTUnwrap(buffer.withUnsafeBytes { StaleConnections.parsePCBList($0) })
        XCTAssertEqual(list.generation, 42)
        XCTAssertEqual(list.connections.count, 2)
        let v4 = list.connections[0]
        XCTAssertEqual(v4.local, address("10.254.0.3"))
        XCTAssertEqual(v4.localPort, 50000)
        XCTAssertEqual(v4.remote, address("203.0.113.7"))
        XCTAssertEqual(v4.remotePort, 443)
        XCTAssertEqual(v4.state, TCPState.established)
        XCTAssertEqual(v4.receiveNext, 0xabcd_ef01)
        XCTAssertEqual(v4.generation, 10)
        let v6 = list.connections[1]
        XCTAssertEqual(v6.local, address("fd00::3"))
        XCTAssertEqual(v6.remote, address("2001:db8::1"))
        XCTAssertEqual(v6.remotePort, 8443)
        XCTAssertEqual(v6.sendMax, 100)
        XCTAssertEqual(v6.initialSend, 99)

        // Cut off mid-record: rejected rather than misread.
        XCTAssertNil(Array(buffer.prefix(buffer.count - 200)).withUnsafeBytes { StaleConnections.parsePCBList($0) })
        XCTAssertNil([UInt8](repeating: 0, count: 4).withUnsafeBytes { StaleConnections.parsePCBList($0) })
    }

    func testSelectsOnlyStaleConnectionsOnTheTunnelAddresses() throws {
        let buffer = pcbBuffer([
            record(local: "10.254.0.3", localPort: 1, remote: "203.0.113.7", remotePort: 443, state: TCPState.established, generation: 5),
            record(local: "10.254.0.3", localPort: 2, remote: "203.0.113.7", remotePort: 443, state: TCPState.synSent, generation: 6),
            record(local: "10.254.0.3", localPort: 3, remote: "203.0.113.7", remotePort: 443, state: TCPState.closeWait, generation: 7),
            record(local: "10.254.0.3", localPort: 4, remote: "203.0.113.7", remotePort: 443, state: TCPState.timeWait, generation: 8),
            record(local: "10.254.0.3", localPort: 5, remote: "0.0.0.0", remotePort: 0, state: TCPState.listen, generation: 9),
            record(local: "10.254.0.4", localPort: 6, remote: "203.0.113.7", remotePort: 443, state: TCPState.established, generation: 10),
            record(local: "192.168.2.10", localPort: 7, remote: "10.254.0.3", remotePort: 443, state: TCPState.established, generation: 11),
            record(local: "fd00::3", localPort: 8, remote: "2001:db8::1", remotePort: 443, state: TCPState.established, generation: 12),
            record(local: "10.254.0.3", localPort: 9, remote: "203.0.113.7", remotePort: 443, state: TCPState.established, generation: 13),
        ], generation: 13)
        let list = try XCTUnwrap(buffer.withUnsafeBytes { StaleConnections.parsePCBList($0) })
        let addresses = Set(StaleConnections.normalize(["10.254.0.3/32", "fd00::3/128"]))

        let all = StaleConnections.select(list, addresses: addresses)
        XCTAssertEqual(all.map(\.localPort), [1, 2, 3, 8, 9])

        // Same-address handover: connections opened after the cutover belong to the new tunnel.
        let old = StaleConnections.select(list, addresses: addresses, createdUpTo: 12)
        XCTAssertEqual(old.map(\.localPort), [1, 2, 3, 8])
    }

    /// The real sysctl, unprivileged: it lists this process's own sockets with their sequence
    /// numbers, which is enough to check the parser against the kernel's actual layout.
    func testReadsOwnLoopbackConnectionFromTheKernel() throws {
        let server = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(server) }
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_addr.s_addr = in_addr_t(INADDR_LOOPBACK).bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &sin) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                XCTAssertEqual(Darwin.bind(server, sa, length), 0)
                XCTAssertEqual(listen(server, 1), 0)
                XCTAssertEqual(getsockname(server, sa, &length), 0)
            }
        }
        let before = try XCTUnwrap(StaleConnections.readPCBList())
        let client = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(client) }
        let connected = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(client, $0, length) }
        }
        XCTAssertEqual(connected, 0)
        let accepted = accept(server, nil, nil)
        defer { close(accepted) }

        var local = sockaddr_in()
        var localLength = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &local) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(client, $0, &localLength) }
        }
        let localPort = UInt16(bigEndian: local.sin_port)
        let serverPort = UInt16(bigEndian: sin.sin_port)

        func ours() throws -> Connection {
            let list = try XCTUnwrap(StaleConnections.readPCBList())
            return try XCTUnwrap(list.connections.first {
                $0.localPort == localPort && $0.remotePort == serverPort && $0.local == self.address("127.0.0.1")
            })
        }

        let first = try ours()
        XCTAssertEqual(first.state, TCPState.established)
        XCTAssertGreaterThan(first.generation, before.generation, "a connection opened later has a larger generation")

        let payload = [UInt8](repeating: 0x41, count: 1234)
        XCTAssertEqual(write(accepted, payload, payload.count), payload.count)
        var buffer = [UInt8](repeating: 0, count: payload.count)
        XCTAssertEqual(recv(client, &buffer, buffer.count, MSG_WAITALL), payload.count)
        let second = try ours()
        XCTAssertEqual(second.receiveNext &- first.receiveNext, UInt32(payload.count))
        XCTAssertEqual(second.generation, first.generation, "the generation stays with the PCB")

        // And selection by address picks it (127.0.0.1 is no tunnel address, so passed directly).
        let selected = StaleConnections.select(try XCTUnwrap(StaleConnections.readPCBList()),
                                               addresses: [address("127.0.0.1")])
        XCTAssertTrue(selected.contains { $0.localPort == localPort && $0.remotePort == serverPort })
    }

    // MARK: - Where the reset needs a lo0 alias

    func testLoopbackAliasOnlyWhereTheStackNeedsIt() {
        let v4 = address("10.254.0.3"), v6 = address("fd00::3"), lan6 = address("2001:db8::5")
        // Gone with its utun: both families need the address back, on lo0.
        let gone = StaleConnections.Placement([])
        XCTAssertTrue(gone.needsLoopbackAlias(v4))
        XCTAssertTrue(gone.needsLoopbackAlias(v6))

        // Same-address handover: on the new tunnel's utun. IPv4 takes lo0 input for it as it
        // is; IPv6 drops it unless lo0 has the address too.
        let handover = StaleConnections.Placement([("utun5", v4), ("utun5", v6), ("en0", lan6)])
        XCTAssertFalse(handover.needsLoopbackAlias(v4))
        XCTAssertTrue(handover.needsLoopbackAlias(v6))
        XCTAssertFalse(handover.needsLoopbackAlias(lan6), "not on a utun: the hybrid check does not apply")
        XCTAssertFalse(handover.isLoopbackOnly(v4, aliased: []), "a raw socket would send into the tunnel")
        XCTAssertFalse(handover.isLoopbackOnly(v6, aliased: [v6]))

        // Already on lo0: nothing to add; a raw socket reaches it.
        let onLoopback = StaleConnections.Placement([("lo0", v4)])
        XCTAssertFalse(onLoopback.needsLoopbackAlias(v4))
        XCTAssertTrue(onLoopback.isLoopbackOnly(v4, aliased: []))
        XCTAssertTrue(gone.isLoopbackOnly(v4, aliased: [v4]))
        XCTAssertFalse(gone.isLoopbackOnly(v4, aliased: []))
    }

    // MARK: - Engine state

    func testStateFromOlderHelpersStillDecodes() throws {
        let old = #"{"name":"work","pid":123,"iface":"utun4","networks":["0.0.0.0/0"],"hostRoutes":[]}"#
        let state = try JSONDecoder().decode(Engine.ActiveState.self, from: Data(old.utf8))
        XCTAssertNil(state.addresses)
        XCTAssertEqual(state.tunnelKind, .wireguard)

        var current = state
        current.addresses = ["10.254.0.3/32", "fd00::3/128"]
        let decoded = try JSONDecoder().decode(Engine.ActiveState.self, from: JSONEncoder().encode(current))
        XCTAssertEqual(decoded.addresses, ["10.254.0.3/32", "fd00::3/128"])
    }
}
