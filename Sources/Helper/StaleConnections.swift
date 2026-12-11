import Darwin
import Foundation

/// Resets the TCP connections still bound to a tunnel's interface addresses once the tunnel
/// is gone, so apps see ECONNRESET at once and reconnect over the new path.
///
/// Without this they hang: a connection keeps the local address it was opened with, and
/// once that address is gone every send fails inside the kernel with EADDRNOTAVAIL, which
/// XNU's tcp_output treats as a soft error for an established connection. TCP retransmits
/// into nothing until its own timeout, and an idle connection (a WebSocket blocked in
/// recv) never notices at all; apps wait out their own 10–30 s timeouts. UDP is fine:
/// sends from a vanished address fail synchronously.
///
/// macOS has no call to drop another process's TCP connection (no `tcpdrop`), so the helper
/// forges the reset the remote end would send: for each connection in the kernel's PCB list
/// (`net.inet.tcp.pcblist64`, which also carries the sequence numbers), a RST from the
/// remote address and port to the local ones. RFC 5961 makes XNU act on a RST only if its
/// sequence number is exactly the next one it expects (`last_ack_sent`); a SYN_SENT
/// connection takes a RST|ACK acknowledging its SYN. The segment is written to lo0 through
/// /dev/bpf and enters the stack as if received there. The stack only takes it for an
/// address that is local, and once the tunnel's utun is gone its address is not: for the
/// few milliseconds of the reset it is aliased on lo0. The connections are frozen by then
/// (nothing can arrive for them), so the sequence numbers read from the PCB list stay valid.
///
/// When the next tunnel has the same address (a handover between two tunnels that share
/// it), the address is already local, on the new utun. IPv4 takes the segment as it is:
/// `net.inet.ip.check_interface` (strong host model) exempts packets received on loopback.
/// IPv6 does not: with `net.inet6.ip6.check_interface` at its default (1, "hybrid"), XNU
/// drops a packet for an address on a utun or ipsec interface that arrived on any other
/// interface, lo0 included, unless that address is also on the receiving interface. So an
/// IPv6 address on a utun is aliased on lo0 as well for the moment of the reset. KAME
/// allows one IPv6 address on several interfaces, and removing the lo0 copy leaves the
/// utun's address and its loopback route alone (`in6_ifremloop` keeps the route while
/// another interface has the address). Moving the address off the utun instead would
/// cut the new tunnel's IPv6 for that moment and, with DAD on utun, leave it tentative
/// for about a second after it came back.
///
/// Every round re-reads the PCB list to see which connections are really gone and moves
/// on to the next strategy in `plan` for the rest, within a fixed time budget.
enum StaleConnections {
    enum Strategy: String {
        /// Writes the segment to lo0 through /dev/bpf: no routing involved, IPv4 and IPv6.
        case loopbackBPF = "bpf on lo0"
        /// Sends it through a raw IPv4 socket (macOS has no IPv6 header-include). It is routed
        /// like any packet to that address, so it only reaches the stack while the address
        /// is on lo0 alone; on a utun it would go into the tunnel, so it is not used then.
        case rawSocket = "raw socket"
    }

    /// Tried in order for whatever the previous step left open. A strategy may appear more
    /// than once: each round uses freshly read sequence numbers.
    static var plan: [Strategy] = [.loopbackBPF, .rawSocket, .loopbackBPF]
    /// How long one round waits for the kernel to process its segments (lo0 input is
    /// asynchronous, but usually done within a millisecond).
    static var settleTime: TimeInterval = 0.025
    /// Upper bound for a whole reset, aliases included; teardown must never stall on it.
    static var budget: TimeInterval = 0.3
    /// Aliases added to lo0 are listed here while they exist, so a helper that dies midway
    /// removes them on its next start. nil: not journaled (command-line use).
    static var aliasJournalPath: String? = Engine.stateDir + "/lo0-aliases"

    // MARK: - Addresses

    /// An IPv4 or IPv6 address as its network-order bytes.
    struct Address: Hashable, CustomStringConvertible {
        let bytes: [UInt8]

        init?(bytes: [UInt8]) {
            guard bytes.count == 4 || bytes.count == 16 else { return nil }
            self.bytes = bytes
        }

        /// Accepts the forms tunnel addresses come in: "10.254.0.3", "10.254.0.3/32",
        /// "fd00::3/128", and OpenVPN's "10.8.0.6 255.255.255.0".
        init?(_ text: String) {
            let core = text.trimmingCharacters(in: .whitespaces)
                .split(whereSeparator: { $0 == "/" || $0 == " " || $0 == "%" }).first.map(String.init) ?? ""
            var v4 = in_addr()
            var v6 = in6_addr()
            if inet_pton(AF_INET, core, &v4) == 1 {
                bytes = withUnsafeBytes(of: &v4) { Array($0) }
            } else if inet_pton(AF_INET6, core, &v6) == 1 {
                bytes = withUnsafeBytes(of: &v6) { Array($0) }
            } else {
                return nil
            }
        }

        init(_ address: in_addr) {
            var address = address
            bytes = withUnsafeBytes(of: &address) { Array($0) }
        }

        init(_ address: in6_addr) {
            var address = address
            bytes = withUnsafeBytes(of: &address) { Array($0) }
        }

        var isV6: Bool { bytes.count == 16 }

        /// Unicast addresses a tunnel could own. Never loopback, link-local (KAME embeds the
        /// scope in those, and they belong to every interface), multicast or unspecified.
        var isTunnelAddress: Bool {
            if isV6 {
                if bytes.allSatisfy({ $0 == 0 }) { return false }                          // ::
                if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return false } // ::1
                if bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 { return false }             // fe80::/10
                if bytes[0] == 0xff { return false }                                       // ff00::/8
                if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff {
                    return false                                                           // ::ffff:0:0/96
                }
                return true
            }
            switch bytes[0] {
            case 0, 127: return false
            case 224...: return false
            case 169 where bytes[1] == 254: return false
            default: return true
            }
        }

        var description: String {
            var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let family = isV6 ? AF_INET6 : AF_INET
            guard bytes.withUnsafeBytes({ inet_ntop(family, $0.baseAddress, &text, socklen_t(text.count)) }) != nil
            else { return "?" }
            return String(cString: text)
        }
    }

    /// The distinct tunnel addresses among `texts`, in order; anything else is dropped.
    static func normalize(_ texts: [String]) -> [Address] {
        var result: [Address] = []
        for text in texts {
            if let address = Address(text), address.isTunnelAddress, !result.contains(address) {
                result.append(address)
            }
        }
        return result
    }

    /// Every address assigned to an interface right now.
    static func assignedAddresses() -> [(iface: String, address: Address)] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let head else { return [] }
        defer { freeifaddrs(head) }
        var result: [(String, Address)] = []
        for entry in sequence(first: head, next: { $0.pointee.ifa_next }) {
            guard let sa = entry.pointee.ifa_addr else { continue }
            let iface = String(cString: entry.pointee.ifa_name)
            switch Int32(sa.pointee.sa_family) {
            case AF_INET:
                let sin = UnsafeRawPointer(sa).loadUnaligned(as: sockaddr_in.self)
                result.append((iface, Address(sin.sin_addr)))
            case AF_INET6:
                let sin6 = UnsafeRawPointer(sa).loadUnaligned(as: sockaddr_in6.self)
                result.append((iface, Address(sin6.sin6_addr)))
            default:
                continue
            }
        }
        return result
    }

    /// The tunnel addresses on `iface` now, as text.
    static func addresses(onInterface iface: String) -> [String] {
        assignedAddresses().filter { $0.iface == iface && $0.address.isTunnelAddress }.map { $0.address.description }
    }

    // MARK: - The kernel's PCB list

    struct Connection: Equatable {
        var local: Address
        var localPort: UInt16
        var remote: Address
        var remotePort: UInt16
        var state: Int32
        var receiveNext: UInt32
        var lastAckSent: UInt32
        var sendMax: UInt32
        var initialSend: UInt32
        /// `inp_gencnt`: taken from a counter when the PCB is created, so it orders
        /// connections by age and tells a PCB apart from a later one with the same ports.
        var generation: UInt64

        struct Key: Hashable {
            var local: Address, localPort: UInt16, remote: Address, remotePort: UInt16, generation: UInt64
        }

        var key: Key { Key(local: local, localPort: localPort, remote: remote, remotePort: remotePort, generation: generation) }

        /// Whether a reset can still do something. LISTEN has no peer, TIME_WAIT has no socket left.
        var isResettable: Bool {
            (TCPState.synSent...TCPState.finWait2).contains(state)
        }

        var summary: String {
            let local = self.local.isV6 ? "[\(self.local)]" : "\(self.local)"
            let remote = self.remote.isV6 ? "[\(self.remote)]" : "\(self.remote)"
            return "\(local):\(localPort) → \(remote):\(remotePort) (\(TCPState.name(state)))"
        }
    }

    /// <netinet/tcp_fsm.h>
    enum TCPState {
        static let closed: Int32 = 0, listen: Int32 = 1, synSent: Int32 = 2, synReceived: Int32 = 3
        static let established: Int32 = 4, closeWait: Int32 = 5, finWait1: Int32 = 6, closing: Int32 = 7
        static let lastAck: Int32 = 8, finWait2: Int32 = 9, timeWait: Int32 = 10

        static func name(_ state: Int32) -> String {
            let names = ["CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "CLOSE_WAIT",
                         "FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT"]
            return names.indices.contains(Int(state)) ? names[Int(state)] : "state \(state)"
        }
    }

    struct PCBList {
        /// `xig_gen`: the counter as of this read. Connections created later have a larger generation.
        var generation: UInt64
        var connections: [Connection]
    }

    /// <netinet/in_pcb.h> inp_vflag
    private static let inpIPv4: UInt8 = 0x1
    private static let inpIPv6: UInt8 = 0x2

    /// Parses `net.inet.tcp.pcblist64`: an `xinpgen` header, one `xtcpcb64` per PCB (each
    /// starting with its length), and a closing `xinpgen`.
    static func parsePCBList(_ buffer: UnsafeRawBufferPointer) -> PCBList? {
        let headerSize = MemoryLayout<xinpgen>.size
        let recordSize = MemoryLayout<xtcpcb64>.size
        guard buffer.count >= headerSize else { return nil }
        let header = buffer.loadUnaligned(as: xinpgen.self)
        var connections: [Connection] = []
        var offset = Int(header.xig_len)
        while offset + headerSize <= buffer.count {
            let length = Int(buffer.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            guard length > headerSize else { break }  // the closing xinpgen
            guard length >= recordSize, offset + recordSize <= buffer.count else { return nil }
            let record = buffer.loadUnaligned(fromByteOffset: offset, as: xtcpcb64.self)
            if let connection = connection(from: record) {
                connections.append(connection)
            }
            offset += length
        }
        return PCBList(generation: header.xig_gen, connections: connections)
    }

    static func connection(from record: xtcpcb64) -> Connection? {
        let inp = record.xt_inpcb
        let local: Address, remote: Address
        // A dual-stack socket connected to an IPv4 peer has INP_IPV4 set and INP_IPV6 cleared.
        if inp.inp_vflag & inpIPv6 != 0 {
            local = Address(inp.inp_dependladdr.inp6_local)
            remote = Address(inp.inp_dependfaddr.inp6_foreign)
        } else if inp.inp_vflag & inpIPv4 != 0 {
            local = Address(inp.inp_dependladdr.inp46_local.ia46_addr4)
            remote = Address(inp.inp_dependfaddr.inp46_foreign.ia46_addr4)
        } else {
            return nil
        }
        return Connection(local: local, localPort: UInt16(bigEndian: inp.inp_lport),
                          remote: remote, remotePort: UInt16(bigEndian: inp.inp_fport),
                          state: record.t_state, receiveNext: record.rcv_nxt, lastAckSent: record.last_ack_sent,
                          sendMax: record.snd_max, initialSend: record.iss, generation: inp.inp_gencnt)
    }

    static func readPCBList() -> PCBList? {
        for _ in 0..<4 {
            var size = 0
            guard sysctlbyname("net.inet.tcp.pcblist64", nil, &size, nil, 0) == 0 else { return nil }
            size += size / 2 + 4096  // connections may appear between the two calls
            var buffer = [UInt8](repeating: 0, count: size)
            let rc = buffer.withUnsafeMutableBytes { sysctlbyname("net.inet.tcp.pcblist64", $0.baseAddress, &size, nil, 0) }
            if rc == 0 {
                return buffer.withUnsafeBytes { parsePCBList(UnsafeRawBufferPointer(rebasing: $0[0..<size])) }
            }
            guard errno == ENOMEM else { return nil }
        }
        return nil
    }

    /// The PCB generation counter now: connections opened after this call compare greater.
    static func generation() -> UInt64? {
        readPCBList()?.generation
    }

    /// The connections a reset of `addresses` is for: bound to exactly one of them, in a
    /// state a reset can end, and (with `createdUpTo`) no newer than that generation.
    static func select(_ list: PCBList, addresses: Set<Address>, createdUpTo: UInt64? = nil) -> [Connection] {
        list.connections.filter { connection in
            addresses.contains(connection.local) && connection.isResettable
                && createdUpTo.map { connection.generation <= $0 } ?? true
        }
    }

    // MARK: - Segments

    enum TCPFlag {
        static let rst: UInt8 = 0x04
        static let ack: UInt8 = 0x10
    }

    /// The Internet checksum (RFC 1071) of `bytes`.
    static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt32(bytes[index]) << 8 | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { sum += UInt32(bytes[index]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum)
    }

    private static func bigEndianBytes<T: FixedWidthInteger>(_ value: T) -> [UInt8] {
        withUnsafeBytes(of: value.bigEndian) { Array($0) }
    }

    /// A 20-byte TCP header without options or payload, checksummed for `source` → `destination`.
    static func tcpSegment(source: Address, sourcePort: UInt16, destination: Address, destinationPort: UInt16,
                           sequence: UInt32, acknowledgment: UInt32, flags: UInt8) -> [UInt8] {
        var tcp: [UInt8] = []
        tcp += bigEndianBytes(sourcePort)
        tcp += bigEndianBytes(destinationPort)
        tcp += bigEndianBytes(sequence)
        tcp += bigEndianBytes(acknowledgment)
        tcp += [5 << 4, flags, 0, 0 /* window */, 0, 0 /* checksum */, 0, 0 /* urgent */]
        var pseudoHeader = source.bytes + destination.bytes
        if source.isV6 {
            pseudoHeader += bigEndianBytes(UInt32(tcp.count))
            pseudoHeader += [0, 0, 0, UInt8(IPPROTO_TCP)]
        } else {
            pseudoHeader += [0, UInt8(IPPROTO_TCP)]
            pseudoHeader += bigEndianBytes(UInt16(tcp.count))
        }
        let sum = checksum(pseudoHeader + tcp)
        tcp[16] = UInt8(sum >> 8)
        tcp[17] = UInt8(sum & 0xff)
        return tcp
    }

    /// `payload` in an IPv4 header. `rawSocketLayout`: ip_len and ip_off in host byte order,
    /// as BSD raw sockets with IP_HDRINCL take them (the kernel swaps them back); the
    /// checksum is always that of the header as it goes on the wire.
    static func ipv4Packet(source: Address, destination: Address, payload: [UInt8], rawSocketLayout: Bool = false) -> [UInt8] {
        let length = UInt16(20 + payload.count)
        let fragment: UInt16 = 0x4000  // don't fragment
        var header: [UInt8] = [0x45, 0]
        header += bigEndianBytes(length)
        header += [0, 0]  // identification
        header += bigEndianBytes(fragment)
        header += [64, UInt8(IPPROTO_TCP), 0, 0]  // TTL, protocol, checksum
        header += source.bytes
        header += destination.bytes
        let sum = checksum(header)
        header[10] = UInt8(sum >> 8)
        header[11] = UInt8(sum & 0xff)
        if rawSocketLayout {
            header.replaceSubrange(2..<4, with: withUnsafeBytes(of: length) { Array($0) })
            header.replaceSubrange(6..<8, with: withUnsafeBytes(of: fragment) { Array($0) })
        }
        return header + payload
    }

    static func ipv6Packet(source: Address, destination: Address, payload: [UInt8]) -> [UInt8] {
        var packet: [UInt8] = [0x60, 0, 0, 0]
        packet += bigEndianBytes(UInt16(payload.count))
        packet += [UInt8(IPPROTO_TCP), 64]  // next header, hop limit
        packet += source.bytes
        packet += destination.bytes
        return packet + payload
    }

    /// The segments that end `connection`, as the remote end would send them: a RST at
    /// `last_ack_sent` (and at `rcv_nxt` too if a delayed ACK keeps them apart), or for
    /// SYN_SENT a RST|ACK acknowledging the SYN.
    static func resetSegments(for connection: Connection) -> [[UInt8]] {
        var sequences: [UInt32]
        var acknowledgment: UInt32 = 0
        var flags = TCPFlag.rst
        if connection.state == TCPState.synSent {
            flags |= TCPFlag.ack
            sequences = [0]
            acknowledgment = connection.sendMax != connection.initialSend ? connection.sendMax : connection.initialSend &+ 1
        } else {
            sequences = [connection.lastAckSent]
            if connection.receiveNext != connection.lastAckSent { sequences.append(connection.receiveNext) }
        }
        return sequences.map { sequence in
            tcpSegment(source: connection.remote, sourcePort: connection.remotePort,
                       destination: connection.local, destinationPort: connection.localPort,
                       sequence: sequence, acknowledgment: acknowledgment, flags: flags)
        }
    }

    // MARK: - Injection

    /// ioctl numbers from <net/bpf.h>; Swift does not import the `_IOW` macros.
    enum IOCtl {
        static func iow(_ group: UInt8, _ number: UInt, size: Int) -> UInt {
            0x8000_0000 | (UInt(size & 0x1fff) << 16) | (UInt(group) << 8) | number
        }

        static let bpfSetFilter = iow(UInt8(ascii: "B"), 103, size: MemoryLayout<bpf_program>.size)
        static let bpfSetInterface = iow(UInt8(ascii: "B"), 108, size: MemoryLayout<ifreq>.size)
        static let bpfSetHeaderComplete = iow(UInt8(ascii: "B"), 117, size: MemoryLayout<UInt32>.size)
    }

    /// A /dev/bpf device bound to lo0 for writing. lo0's link type is DLT_NULL: each frame
    /// is the packet behind its address family as a host-order 32-bit word; with the header
    /// marked complete, lo0 loops the frame straight into its input path.
    private final class LoopbackWriter {
        private let fd: Int32

        init?() {
            var fd: Int32 = -1
            for unit in 0..<256 {
                fd = open("/dev/bpf\(unit)", O_RDWR)
                if fd >= 0 || errno != EBUSY { break }
            }
            guard fd >= 0 else { return nil }
            // It never reads: a filter that accepts nothing keeps lo0 traffic out of its buffer.
            var reject = bpf_insn(code: UInt16(BPF_RET | BPF_K), jt: 0, jf: 0, k: 0)
            var ifr = ifreq()
            withUnsafeMutableBytes(of: &ifr.ifr_name) { name in
                for (index, byte) in "lo0".utf8.enumerated() { name[index] = byte }
            }
            var complete: UInt32 = 1
            let ok = withUnsafeMutablePointer(to: &reject) { insns -> Bool in
                var program = bpf_program(bf_len: 1, bf_insns: insns)
                return ioctl(fd, IOCtl.bpfSetFilter, &program) == 0
            } && ioctl(fd, IOCtl.bpfSetInterface, &ifr) == 0
                && ioctl(fd, IOCtl.bpfSetHeaderComplete, &complete) == 0
            guard ok else {
                close(fd)
                return nil
            }
            self.fd = fd
        }

        deinit { close(fd) }

        func send(_ packet: [UInt8], v6: Bool) -> Bool {
            let family = UInt32(v6 ? AF_INET6 : AF_INET)
            let frame = withUnsafeBytes(of: family) { Array($0) } + packet
            return frame.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) } == frame.count
        }
    }

    private final class RawIPv4Writer {
        private let fd: Int32

        init?() {
            let fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW)
            guard fd >= 0 else { return nil }
            var on: Int32 = 1
            setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &on, socklen_t(MemoryLayout<Int32>.size))
            self.fd = fd
        }

        deinit { close(fd) }

        func send(_ packet: [UInt8], to destination: Address) -> Bool {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            withUnsafeMutableBytes(of: &sin.sin_addr) { $0.copyBytes(from: destination.bytes) }
            return withUnsafePointer(to: &sin) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, packet, packet.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            } == packet.count
        }
    }

    /// Sends the resets for `connections` with `strategy`; returns how many segments went out.
    /// `loopbackOnly`: addresses on lo0 and no other interface, the only ones a raw socket
    /// delivers locally.
    private static func inject(_ connections: [Connection], via strategy: Strategy, loopbackOnly: Set<Address>) -> Int {
        var sent = 0
        switch strategy {
        case .loopbackBPF:
            guard let writer = LoopbackWriter() else { return 0 }
            for connection in connections {
                for segment in resetSegments(for: connection) {
                    let packet = connection.local.isV6
                        ? ipv6Packet(source: connection.remote, destination: connection.local, payload: segment)
                        : ipv4Packet(source: connection.remote, destination: connection.local, payload: segment)
                    if writer.send(packet, v6: connection.local.isV6) { sent += 1 }
                }
            }
        case .rawSocket:
            guard let writer = RawIPv4Writer() else { return 0 }
            for connection in connections where !connection.local.isV6 && loopbackOnly.contains(connection.local) {
                for segment in resetSegments(for: connection) {
                    // Should a kernel ever take ip_len in network order, the host-order length
                    // reads as larger than the packet and sendto fails with EINVAL: try that next.
                    let packets = [true, false].map {
                        ipv4Packet(source: connection.remote, destination: connection.local, payload: segment, rawSocketLayout: $0)
                    }
                    if packets.contains(where: { writer.send($0, to: connection.local) }) { sent += 1 }
                }
            }
        }
        return sent
    }

    // MARK: - lo0 aliases

    /// Where addresses are assigned, as far as the reset cares.
    struct Placement {
        var onLoopback: Set<Address> = []
        /// Interfaces other than lo0 per address.
        var elsewhere: [Address: [String]] = [:]

        init(_ assignments: [(iface: String, address: Address)]) {
            for (iface, address) in assignments {
                if iface == "lo0" {
                    onLoopback.insert(address)
                } else {
                    elsewhere[address, default: []].append(iface)
                }
            }
        }

        /// Whether segments for `address` need it on lo0 to be accepted from lo0: when it is
        /// on no interface at all, or (IPv6) only on utun/ipsec interfaces, whose addresses
        /// XNU guards against packets received elsewhere.
        func needsLoopbackAlias(_ address: Address) -> Bool {
            if onLoopback.contains(address) { return false }
            guard let ifaces = elsewhere[address], !ifaces.isEmpty else { return true }
            return address.isV6 && ifaces.allSatisfy { $0.hasPrefix("utun") || $0.hasPrefix("ipsec") }
        }

        /// Whether `address` is on lo0 (or was just aliased there) and on nothing else.
        func isLoopbackOnly(_ address: Address, aliased: [Address]) -> Bool {
            (onLoopback.contains(address) || aliased.contains(address)) && (elsewhere[address] ?? []).isEmpty
        }
    }

    private static func aliasArgs(_ address: Address, add: Bool) -> [String] {
        let family = address.isV6 ? "inet6" : "inet"
        return add ? ["lo0", family, "\(address)/\(address.isV6 ? 128 : 32)", "alias"]
                   : ["lo0", family, "\(address)", "-alias"]
    }

    /// Aliases each of `addresses` on lo0; returns those it added. `existing`: aliases added
    /// earlier in the same reset, which stay in the journal.
    private static func addLoopbackAliases(_ addresses: [Address], existing: [Address]) -> [Address] {
        guard !addresses.isEmpty else { return [] }
        writeJournal(existing + addresses)
        let lock = NSLock()
        var added: [Address] = []
        Shell.runParallelForEach(addresses) { address in
            if (try? Shell.run("/sbin/ifconfig", aliasArgs(address, add: true)))?.status == 0 {
                lock.lock(); added.append(address); lock.unlock()
            }
        }
        return added
    }

    private static func removeLoopbackAliases(_ addresses: [Address]) {
        if !addresses.isEmpty {
            Shell.runParallel("/sbin/ifconfig", addresses.map { aliasArgs($0, add: false) })
        }
        if let path = aliasJournalPath { try? FileManager.default.removeItem(atPath: path) }
    }

    private static func writeJournal(_ addresses: [Address]) {
        guard let path = aliasJournalPath else { return }
        let text = addresses.map(\.description).joined(separator: "\n") + "\n"
        FileManager.default.createFile(atPath: path, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600])
    }

    /// Removes lo0 aliases a previous helper added for a reset and did not get to remove.
    static func removeLeftoverAliases() {
        guard let path = aliasJournalPath, let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
        let onLoopback = Set(assignedAddresses().filter { $0.iface == "lo0" }.map(\.address))
        let leftover = normalize(text.components(separatedBy: .newlines)).filter(onLoopback.contains)
        if !leftover.isEmpty {
            log("Removing lo0 aliases left over from an interrupted reset: " + leftover.map(\.description).joined(separator: ", "))
        }
        removeLoopbackAliases(leftover)
    }

    // MARK: - Reset

    struct Outcome {
        var found = 0
        var remaining: [Connection] = []
        var milliseconds: Double = 0
        var reset: Int { found - remaining.count }
    }

    /// Resets every TCP connection bound to one of `addresses` (a tunnel's interface
    /// addresses, in any form `Address` takes) and, with `createdUpTo`, opened no later than
    /// that PCB generation. Call it once the tunnel can no longer deliver anything to them.
    /// Logs one line if there was anything to reset.
    @discardableResult
    static func reset(addresses texts: [String], createdUpTo: UInt64? = nil, logAlways: Bool = false) -> Outcome {
        let start = DispatchTime.now()
        var outcome = Outcome()
        let addresses = normalize(texts)
        guard !addresses.isEmpty else { return outcome }
        let label = addresses.map(\.description).joined(separator: ", ")
        guard let list = readPCBList() else {
            log("Warning: cannot read the TCP connection list; connections bound to \(label) are left to time out")
            return outcome
        }
        var open = select(list, addresses: Set(addresses), createdUpTo: createdUpTo)
        outcome.found = open.count
        if open.isEmpty {
            if logAlways { log("No connections bound to \(label)") }
            return outcome
        }

        let deadline = start.uptimeNanoseconds + UInt64(budget * 1e9)
        var aliased: [Address] = []
        var tried: [String] = []
        for strategy in plan {
            guard !open.isEmpty, DispatchTime.now().uptimeNanoseconds < deadline else { break }
            let placement = Placement(assignedAddresses())
            let wanted = Set(open.map(\.local)).filter { placement.needsLoopbackAlias($0) && !aliased.contains($0) }
            aliased += addLoopbackAliases(addresses.filter(wanted.contains), existing: aliased)
            let loopbackOnly = Set(open.map(\.local)).filter { placement.isLoopbackOnly($0, aliased: aliased) }
            guard inject(open, via: strategy, loopbackOnly: loopbackOnly) > 0 else { continue }
            tried.append(strategy.rawValue)
            open = awaitClosed(open, deadline: min(deadline, DispatchTime.now().uptimeNanoseconds + UInt64(settleTime * 1e9)))
        }
        if !aliased.isEmpty || aliasJournalPath.map(FileManager.default.fileExists) == true {
            removeLoopbackAliases(aliased)
        }

        outcome.remaining = open
        outcome.milliseconds = Double(DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1e6
        let time = String(format: outcome.milliseconds < 10 ? "%.1f ms" : "%.0f ms", outcome.milliseconds)
        let noun = outcome.found == 1 ? "connection" : "connections"
        if open.isEmpty {
            log("Reset \(outcome.found) \(noun) bound to \(label) (\(time))")
        } else {
            let shown = open.prefix(5).map(\.summary).joined(separator: ", ")
            log("Reset \(outcome.reset) of \(outcome.found) \(noun) bound to \(label) (\(time), tried "
                + (tried.isEmpty ? "nothing: no injection worked" : tried.joined(separator: ", "))
                + "); still open: \(shown)\(open.count > 5 ? ", …" : "")")
        }
        return outcome
    }

    /// Polls the PCB list until none of `connections` is open any more or `deadline` passes;
    /// returns those still open, with their current sequence numbers.
    private static func awaitClosed(_ connections: [Connection], deadline: UInt64) -> [Connection] {
        var open = connections
        var pause: useconds_t = 200
        while true {
            usleep(pause)
            pause = min(pause * 2, 2_000)
            guard let list = readPCBList() else { return open }
            let current = Dictionary(list.connections.map { ($0.key, $0) }, uniquingKeysWith: { first, _ in first })
            open = open.compactMap { current[$0.key] }.filter(\.isResettable)
            if open.isEmpty || DispatchTime.now().uptimeNanoseconds >= deadline { return open }
        }
    }

    /// `wireguard-client-helper --reset-connections <address>…`: a reset as a teardown would do
    /// it, for scripts/dev/stale-reset-lab.sh. Exit status 0 if nothing was left open.
    static func runCommandLine(_ arguments: [String]) -> Int32 {
        guard !normalize(arguments).isEmpty else {
            FileHandle.standardError.write(Data("usage: wireguard-client-helper --reset-connections <address>…\n".utf8))
            return 2
        }
        aliasJournalPath = nil
        return reset(addresses: arguments, logAlways: true).remaining.isEmpty ? 0 : 1
    }
}
