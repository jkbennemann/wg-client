import AppKit
import Shared

/// What the user typed into the credentials prompt.
struct CredentialAnswer {
    var credentials: TunnelCredentials
    /// "Remember in Keychain" was ticked.
    var remember: Bool
}

/// The sign-in prompt for an OpenVPN tunnel: an alert with a field for each thing the
/// helper asked for. A modal alert works from the menu-bar (accessory) app without a
/// window of its own, like the app's other alerts.
enum CredentialPrompt {
    /// Must run on the main thread. nil when cancelled.
    /// - Parameters:
    ///   - fields: what to ask for.
    ///   - prefill: values to start from (the username after a rejected password).
    ///   - note: why it asks again, e.g. the rejection.
    ///   - rememberDefault: the checkbox's initial state.
    static func run(tunnel name: String, fields: CredentialRequest, prefill: TunnelCredentials,
                    note: String?, rememberDefault: Bool) -> CredentialAnswer? {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.icon = NSImage(systemSymbolName: "lock.shield", accessibilityDescription: nil)
        if fields.username || fields.password {
            alert.messageText = "Sign in to “\(name)”"
        } else if fields.privateKeyPassphrase {
            alert.messageText = "Unlock the private key for “\(name)”"
        } else {
            alert.messageText = "“\(name)” asks a question"
        }
        alert.informativeText = note ?? "The VPN server needs \(fields.summary) to connect."

        var rows: [NSView] = []
        func field(_ label: String, secure: Bool, value: String?) -> NSTextField {
            let input = secure ? NSSecureTextField() : NSTextField()
            input.stringValue = value ?? ""
            input.placeholderString = label
            input.translatesAutoresizingMaskIntoConstraints = false
            input.widthAnchor.constraint(equalToConstant: 260).isActive = true
            let caption = NSTextField(labelWithString: label + ":")
            caption.alignment = .right
            caption.translatesAutoresizingMaskIntoConstraints = false
            caption.widthAnchor.constraint(equalToConstant: 90).isActive = true
            let row = NSStackView(views: [caption, input])
            row.orientation = .horizontal
            row.alignment = .firstBaseline
            rows.append(row)
            return input
        }

        let username = fields.username ? field("Username", secure: false, value: prefill.username) : nil
        let password = fields.password ? field("Password", secure: true, value: nil) : nil
        let passphrase = fields.privateKeyPassphrase ? field("Passphrase", secure: true, value: nil) : nil
        var response: NSTextField?
        if let challenge = fields.challenge {
            let question = NSTextField(wrappingLabelWithString: challenge.text)
            question.preferredMaxLayoutWidth = 354
            rows.append(question)
            response = field("Response", secure: !challenge.echo, value: nil)
        }

        // Only what is the same at every login can be remembered.
        let rememberable = fields.username || fields.password || fields.privateKeyPassphrase
        let remember = NSButton(checkboxWithTitle: "Remember in Keychain", target: nil, action: nil)
        remember.state = rememberDefault ? .on : .off
        if rememberable { rows.append(remember) }

        let stack = NSStackView(views: rows)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.frame = NSRect(x: 0, y: 0, width: 360, height: stack.fittingSize.height)
        alert.accessoryView = stack
        alert.addButton(withTitle: "Connect")
        alert.addButton(withTitle: "Cancel")
        alert.layout()
        let first = [username?.stringValue.isEmpty == false ? nil : username, password, passphrase, response]
            .compactMap { $0 }.first ?? password
        alert.window.initialFirstResponder = first

        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        var credentials = prefill
        if let username { credentials.username = username.stringValue.trimmingCharacters(in: .whitespaces) }
        if let password { credentials.password = password.stringValue }
        if let passphrase { credentials.privateKeyPassphrase = passphrase.stringValue }
        if let response {
            credentials.challengeResponse = response.stringValue
            credentials.challengeState = fields.challenge?.state
            if let issuedTo = fields.challenge?.username { credentials.username = issuedTo }
        }
        return CredentialAnswer(credentials: credentials, remember: rememberable && remember.state == .on)
    }
}
