import SwiftUI
import AppKit
import UniformTypeIdentifiers
import Shared

struct LogView: View {
    @State private var text: String = ""
    @State private var loading = true
    @State private var errorMessage: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Text("Helper Log")
                    .font(.headline)
                Spacer()
                if loading {
                    ProgressView().controlSize(.small)
                }
                // The file itself is root-only (it can hold OpenVPN usernames), so Finder could
                // not open it; these work on the text the helper sent.
                Button(action: copyAll) {
                    Label("Copy", systemImage: "doc.on.doc")
                }
                .disabled(text.isEmpty)
                .help("Copy the whole log shown here")
                Button(action: saveAs) {
                    Label("Save As…", systemImage: "square.and.arrow.down")
                }
                .disabled(text.isEmpty)
                .help("Save the log shown here to a file, e.g. to attach to a bug report")
                Button(action: load) {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .keyboardShortcut("r")
            }
            .padding(10)

            Divider()

            LogTextView(text: displayText)
        }
        .frame(minWidth: 640, minHeight: 420)
        .onAppear(perform: load)
    }

    private var displayText: String {
        if let errorMessage { return errorMessage }
        if text.isEmpty && !loading { return "(log is empty)" }
        return text
    }

    private func copyAll() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private func saveAs() {
        let panel = NSSavePanel()
        panel.title = "Save Log"
        panel.nameFieldStringValue = "wg-client-helper.log"
        panel.allowedContentTypes = [.plainText, .log]
        panel.allowsOtherFileTypes = true
        let snapshot = text
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try snapshot.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "Could not save the log"
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }

    private func load() {
        loading = true
        errorMessage = nil
        DispatchQueue.global().async {
            var result: String = ""
            var failure: String?
            do {
                result = try HelperClient.fetchLog()
            } catch {
                failure = "Could not read the log: \(error.localizedDescription)"
            }
            DispatchQueue.main.async {
                loading = false
                if let failure {
                    errorMessage = failure
                } else {
                    text = result
                }
            }
        }
    }
}

/// Read-only, selectable log text scrolled to the end. Backed by NSTextView because a
/// SwiftUI `Text` lays out its whole string on the main thread: the 256 KiB tail the
/// helper sends froze the window for ~5 s on every open, refresh, and resize.
private struct LogTextView: NSViewRepresentable {
    let text: String

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = NSTextView.scrollableTextView()
        let textView = scrollView.documentView as! NSTextView
        textView.isEditable = false
        textView.isSelectable = true
        textView.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
        textView.textContainerInset = NSSize(width: 6, height: 6)
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        guard let textView = scrollView.documentView as? NSTextView, textView.string != text else { return }
        textView.string = text
        textView.scrollToEndOfDocument(nil)
    }
}
