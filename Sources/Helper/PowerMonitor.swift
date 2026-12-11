import Foundation
import IOKit
import IOKit.pwr_mgt

/// Calls `onWake` when the Mac wakes from sleep, on a private queue. Automatic connection
/// starts afresh then (a pause ends, the backoff resets): waking is a new start.
///
/// Registering for system power messages also means answering the ones that ask before
/// sleep; they are allowed at once, so the helper never holds sleep up.
final class PowerMonitor {
    // IOKit's message constants are function-like macros that Swift does not import:
    // iokit_common_msg(n) is 0xE0000000 | n (IOMessage.h).
    private static let canSystemSleep: UInt32 = 0xE000_0270
    private static let systemWillSleep: UInt32 = 0xE000_0280
    private static let systemHasPoweredOn: UInt32 = 0xE000_0300

    private let queue = DispatchQueue(label: "power-monitor")
    private let onWake: () -> Void
    private var rootPort: io_connect_t = 0
    private var notifyPort: IONotificationPortRef?
    private var notifier: io_object_t = 0

    init(onWake: @escaping () -> Void) {
        self.onWake = onWake
    }

    func start() {
        let context = Unmanaged.passUnretained(self).toOpaque()
        let callback: IOServiceInterestCallback = { context, _, messageType, argument in
            guard let context else { return }
            Unmanaged<PowerMonitor>.fromOpaque(context).takeUnretainedValue().handle(messageType, argument)
        }
        rootPort = IORegisterForSystemPower(context, &notifyPort, callback, &notifier)
        guard rootPort != 0, let notifyPort else {
            log("Warning: cannot watch for wake from sleep; automatic connection resumes on network changes only")
            return
        }
        IONotificationPortSetDispatchQueue(notifyPort, queue)
    }

    private func handle(_ messageType: UInt32, _ argument: UnsafeMutableRawPointer?) {
        switch messageType {
        case Self.canSystemSleep, Self.systemWillSleep:
            IOAllowPowerChange(rootPort, Int(bitPattern: argument))
        case Self.systemHasPoweredOn:
            onWake()
        default:
            break
        }
    }
}
