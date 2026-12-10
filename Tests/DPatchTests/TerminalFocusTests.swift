import AppKit
import SwiftTerm
import Testing

@testable import DPatch

/// The run's terminal must take keyboard focus by itself and on a click, or answers typed at
/// Homebrew's y/N questions and sudo's password prompt go nowhere.
@MainActor @Suite struct TerminalFocusTests {
    private func window(with view: NSView) -> NSWindow {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 600, height: 400), styleMask: [.titled], backing: .buffered,
            defer: false)
        window.isReleasedWhenClosed = false
        let other = NSTextField(frame: NSRect(x: 0, y: 360, width: 100, height: 20))
        window.contentView?.addSubview(other)
        view.frame = NSRect(x: 0, y: 0, width: 600, height: 340)
        window.contentView?.addSubview(view)
        // Ordered in so the window delivers clicks; it need not become key.
        _ = NSApplication.shared
        window.orderFront(nil)
        return window
    }

    /// Suspends rather than spinning the run loop: tests run on the main queue, so main-queue
    /// work the view defers would not run while a nested run loop spins inside the test.
    private func settle() async throws { try await Task.sleep(for: .milliseconds(200)) }

    private func click(_ view: NSView, in window: NSWindow) {
        let point = view.convert(NSPoint(x: 100, y: 100), to: nil)
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
            let event = NSEvent.mouseEvent(
                with: type, location: point, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1)!
            window.sendEvent(event)
        }
    }

    @Test func focusesItselfWhenAddedToAWindow() async throws {
        let view = FocusingTerminalView(frame: .zero)
        let window = window(with: view)
        defer { window.close() }
        try await settle()
        #expect(window.firstResponder === view)
    }

    @Test func aClickFocusesIt() async throws {
        let view = FocusingTerminalView(frame: .zero)
        let window = window(with: view)
        defer { window.close() }
        try await settle()
        window.makeFirstResponder(nil)
        click(view, in: window)
        #expect(window.firstResponder === view)
    }
}
