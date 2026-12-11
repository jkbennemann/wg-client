import XCTest
import Shared
@testable import wireguard_client_helper

/// What keeps an activation from leaving things behind or blocking the user: cleanup after a
/// spawn, bounded lookups, and cancellation. Real child processes, no root.
final class ActivationSafetyTests: XCTestCase {
    private func spawnSleeper() throws -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["30"]
        try process.run()
        return process
    }

    private func stop(_ process: Process) {
        guard process.isRunning else { return }
        kill(process.processIdentifier, SIGTERM)
        process.waitUntilExit()
    }

    func testAFailedEndpointLookupStopsTheSpawnedProcess() throws {
        // Finding 1: wireguard-go was started, then the endpoint lookup failed; it must not be
        // left running.
        let process = try spawnSleeper()
        defer { stop(process) }
        XCTAssertThrowsError(try Engine.afterSpawn(process, stop: stop) { _ in
            try Endpoint.resolveAll(["vpn.example.com:51820", nil], deadline: 1, resolve: { _ in
                throw HelperError("Cannot resolve endpoint vpn.example.com:51820: nodename nor servname provided")
            })
        })
        XCTAssertFalse(process.isRunning)
        XCTAssertFalse(AutoConnect.isPermanent(HelperError("Cannot resolve endpoint x")), "retried, so it must not leak")
    }

    func testCancellationAfterTheSpawnStopsTheProcess() throws {
        let process = try spawnSleeper()
        defer { stop(process) }
        let cancel = ActivationCancel()
        cancel.cancel()
        XCTAssertThrowsError(try Engine.afterSpawn(process, stop: stop) { _ -> Int in
            if cancel.isCancelled { throw ActivationCancelled() }
            return 1
        }) { XCTAssertTrue($0 is ActivationCancelled) }
        XCTAssertFalse(process.isRunning)
        // Success leaves it running.
        let kept = try spawnSleeper()
        defer { stop(kept) }
        XCTAssertEqual(try Engine.afterSpawn(kept, stop: stop) { _ in 7 }, 7)
        XCTAssertTrue(kept.isRunning)
    }

    func testEndpointLookupsAreBounded() throws {
        let start = Date()
        XCTAssertThrowsError(try Endpoint.resolveAll(["slow.example:51820"], deadline: 0.2, resolve: { endpoint in
            Thread.sleep(forTimeInterval: 2)
            return endpoint
        })) { error in
            XCTAssertTrue(error.localizedDescription.contains("within"), error.localizedDescription)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)
        // All at once, in order, nil kept.
        let resolved = try Endpoint.resolveAll(["a:1", nil, "b:2"], deadline: 2, resolve: { "resolved-" + $0 })
        XCTAssertEqual(resolved, ["resolved-a:1", nil, "resolved-b:2"])
    }

    func testOpenVPNWaitStopsPromptlyWhenCancelled() throws {
        // Finding 2/7: the connect wait checks the cancellation and stops openvpn.
        let process = try spawnSleeper()
        defer { stop(process) }
        let management = OpenVPNManagement(socketPath: "/nonexistent", credentials: TunnelCredentials())
        let cancel = ActivationCancel()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { cancel.cancel() }
        let start = Date()
        XCTAssertThrowsError(try OpenVPN.awaitConnection(
            process: process, management: management, timeout: 20, server: "test",
            stop: { kill($0, SIGTERM) }, connected: { () -> Bool? in nil }, isCancelled: { cancel.isCancelled })) {
            XCTAssertTrue($0 is ActivationCancelled)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
        process.waitUntilExit()
        XCTAssertFalse(process.isRunning)
    }

    func testUserRequestsAndPauseCancelAnAutomaticActivation() throws {
        // Findings 2, 3, 7, 8: any request that may change the active tunnel (up, down, delete,
        // rename) and Pause stop an automatic activation under way.
        let savedSettings = HelperSettings.path
        let savedMemory = AutoConnector.memoryPath
        let dir = NSTemporaryDirectory() + "wg-auto-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        HelperSettings.path = dir + "/settings.json"
        AutoConnector.memoryPath = dir + "/auto-connect.json"
        defer {
            HelperSettings.path = savedSettings
            AutoConnector.memoryPath = savedMemory
            try? FileManager.default.removeItem(atPath: dir)
        }
        let connector = AutoConnector(engine: Engine())

        let first = connector.beginActivation()
        var ranWhileCancelled = false
        connector.userOperation { ranWhileCancelled = first.isCancelled }
        XCTAssertTrue(ranWhileCancelled, "cancelled before the request's own work starts")
        connector.endActivation(first)

        let second = connector.beginActivation()
        connector.pause()
        XCTAssertTrue(second.isCancelled)
        connector.endActivation(second)

        // Done activations are not cancelled by later requests.
        let third = connector.beginActivation()
        connector.endActivation(third)
        connector.userOperation {}
        XCTAssertFalse(third.isCancelled)
        connector.waitUntilIdle()
    }
}
