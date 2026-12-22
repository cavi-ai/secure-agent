import AppKit
import Foundation
import SwiftUI
import UserNotifications

@MainActor
public final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    private lazy var statusItemController = StatusItemController { [weak self] in self?.makeStatusItem() }
    private var statusItem: NSStatusItem? { statusItemController.item }
    private let state: AppState
    let popover = NSPopover()
    private var launchTask: Task<Void, Never>?
    private var daemonStartTask: Task<Void, Never>?
    private var routingTask: Task<Void, Never>?
    private var claimedInstance = false
    /// A repair URL that arrives before launch finishes waits for it.
    private var launched = false
    private var telemetryRepairRequested = false
    private var consoleReconnectRequested = false

    public override init() {
        state = AppState()
        super.init()
    }

    /// Tests drive the status item from a state backed by a stub daemon.
    init(state: AppState) {
        self.state = state
        super.init()
    }

    public func applicationDidFinishLaunching(_ notification: Notification) {
        // The Dock is the durable fallback control when macOS hides a status
        // item. Monitoring must never depend on an unobservable AX frame.
        NSApp.setActivationPolicy(.regular)

        // Put a usable menu bar control on screen before setup or daemon work.
        guard setupStatusItem() else {
            let alert = NSAlert()
            alert.messageText = "Secure Agent could not appear in the menu bar"
            alert.informativeText = "Monitoring was not started. Quit another copy or free menu bar space, then reopen Secure Agent."
            alert.addButton(withTitle: "OK")
            NSApp.activate(ignoringOtherApps: true)
            alert.runModal()
            NSApp.terminate(nil)
            return
        }
        setupPopover()
        SettingsWindowController.shared.appState = state
        OnboardingWindowController.shared.appState = state
        launchTask = Task { [weak self] in
            guard let self else { return }
            guard await AppInstanceGuard.shared.claimOrExplain() else {
                if !Task.isCancelled { NSApp.terminate(nil) }
                return
            }
            claimedInstance = true
            guard !Task.isCancelled else { return }
            if AppPreferences.shared.bool(forKey: "setupWizardDismissed") {
                SettingsWindowController.shared.show()
            }
            finishLaunching()
        }
    }

    public func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        // A status bar button may count as a visible window here; Dock clicks
        // should still restore the Settings control surface after it closes.
        statusItemController.reconcile()
        SettingsWindowController.shared.show()
        return true
    }

    private func finishLaunching() {
        // Self-heal any legacy KeepAlive LaunchAgent, then run the daemon as a
        // child of this app so it lives and dies with the visible menu bar icon.
        // The migration's launchctl call runs off the main thread; the daemon
        // starts once it is done.
        daemonStartTask = Task { @MainActor in
            await SetupManager.shared.migrateLegacyLaunchAgent()
            guard !Task.isCancelled else { return }
            SetupManager.shared.migrateTelemetryChoice()
            DaemonSupervisor.shared.start()
        }
        SetupManager.shared.refreshInstalledHooks()
        NotificationManager.shared.requestAuthorization()
        UNUserNotificationCenter.current().delegate = self
        // Existing telemetry choices keep their repair path. First-use setup
        // defers the optional service until the operator explicitly enables it.
        SetupManager.shared.refreshESState()
        launched = true
        if telemetryRepairRequested {
            telemetryRepairRequested = false
            Task { await SetupManager.shared.reregisterESService() }
        }

        state.onChange = { [weak self] in self?.updateStatusIcon() }
        state.onNewCriticalFlag = { [weak self] in self?.flashStatusBadge() }
        state.start()
        if consoleReconnectRequested {
            consoleReconnectRequested = false
            reconnectConsole()
        }

        routingTask = Task {
            await SetupManager.shared.reapplyClaudeRouting()
        }
        Task {
            await SetupManager.shared.refreshState()
            OnboardingWindowController.shared.showOnceIfNeeded()
        }
    }

    /// `secure-agent://telemetry/repair`, from `secure-agent telemetry repair`:
    /// re-register the file-telemetry helper now.
    public func application(_ application: NSApplication, open urls: [URL]) {
        if urls.contains(where: ConsoleOpener.isReconnectURL) {
            if launched { reconnectConsole() }
            else { consoleReconnectRequested = true }
        }
        guard urls.contains(where: ESAutopilot.isRepairURL) else { return }
        if launched {
            Task { await SetupManager.shared.reregisterESService() }
        } else {
            telemetryRepairRequested = true
        }
    }

    private func reconnectConsole() {
        Task {
            await state.reconnectConsole()
            if state.lastError != nil {
                SettingsWindowController.shared.show()
                NSApp.activate(ignoringOtherApps: true)
            }
        }
    }

    public func applicationWillTerminate(_ notification: Notification) {
        // Quitting the app must disengage hooks immediately and take the daemon
        // with it — no hidden survivor, and no fail-closed hook denials while
        // the daemon is shutting down. Only the instance that claimed the lease
        // owns the shared routing, daemon, and lock file.
        launchTask?.cancel()
        daemonStartTask?.cancel()
        routingTask?.cancel()
        flashTask?.cancel()
        if claimedInstance {
            AppInstanceGuard.shared.release()
        }
        statusItemController.stop()
        state.stop()
        guard claimedInstance else { return }
        // Routing points Claude Code at this app's proxy; take it back before
        // the proxy goes away.
        SetupManager.shared.withdrawClaudeRouting()
        DaemonSupervisor.shared.stop()
    }

    /// The console's `--brand` purple (style.css): hsl(248 92% 70%) on a dark
    /// menu bar, hsl(248 62% 52%) on a light one.
    static let statusTint = NSColor(name: "SecureAgentBrand") { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(srgbRed: 0.498, green: 0.424, blue: 0.976, alpha: 1)
            : NSColor(srgbRed: 0.302, green: 0.222, blue: 0.818, alpha: 1)
    }

    private func setupStatusItem() -> Bool {
        statusItemController.start()
    }

    /// Kept separate from daemon startup so launch visibility can be tested.
    func makeStatusItem() -> NSStatusItem? {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.isVisible = true
        let presentation = state.statusPresentation
        let colors = Self.colors(for: presentation.tone)
        guard let button = item.button,
              let icon = Self.statusIcon(presentation.glyph.rawValue, foreground: colors.foreground, detail: colors.detail, isTemplate: presentation.isTemplate) else {
            NSStatusBar.system.removeStatusItem(item)
            return nil
        }
        button.image = icon
        button.title = ""
        button.toolTip = presentation.label
        button.setAccessibilityLabel(presentation.label)
        button.target = self
        button.action = #selector(statusItemClicked)
        button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        applyStatusIcon(to: button)
        return item
    }

    func setupPopover() {
        popover.behavior = .transient
        popover.animates = true
        popover.contentViewController = NSHostingController(rootView: ConsoleView(state: state))
    }

    @objc private func statusItemClicked() {
        guard let button = statusItem?.button else { return }
        if NSApp.currentEvent?.type == .rightMouseUp {
            showRightClickMenu(button)
        } else {
            togglePopover(button)
        }
    }

    func togglePopover(_ button: NSStatusBarButton) {
        if popover.isShown {
            popover.performClose(nil)
        } else {
            state.refresh()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            guard let window = popover.contentViewController?.view.window else { return }
            window.collectionBehavior.formUnion(Self.popoverSpaces)
            window.makeKey()
        }
    }

    /// A Dock app's windows stay off another app's fullscreen Space; the
    /// popover joins whichever Space is in front, like other menu bar items.
    static let popoverSpaces: NSWindow.CollectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

    /// A small native menu on right-click: the quick actions that don't belong
    /// in the popover (Pause, Setup, Uninstall, Quit).
    private func showRightClickMenu(_ button: NSStatusBarButton) {
        let menu = NSMenu()
        func item(_ title: String, _ symbol: String, _ action: Selector, _ key: String = "") -> NSMenuItem {
            let it = NSMenuItem(title: title, action: action, keyEquivalent: key)
            it.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)
            it.target = self
            return it
        }
        menu.addItem(item(state.isPaused ? "Resume alerts" : "Pause alerts",
                          state.isPaused ? "play.circle" : "pause.circle", #selector(pauseClicked)))
        menu.addItem(item("Settings…", "gearshape.2", #selector(settingsClicked), ","))
        menu.addItem(item("Setup & Permissions…", "gearshape", #selector(setupClicked)))
        menu.addItem(item("Run Doctor…", "stethoscope", #selector(doctorClicked)))
        menu.addItem(item("Uninstall…", "trash", #selector(uninstallClicked)))
        menu.addItem(.separator())
        menu.addItem(item("Quit Secure Agent", "power", #selector(quitClicked), "q"))

        statusItem?.menu = menu
        button.performClick(nil)
        statusItem?.menu = nil
    }

    private func updateStatusIcon() {
        guard let button = statusItem?.button else { return }
        applyStatusIcon(to: button)
    }

    private struct StatusIconCacheKey: Hashable {
        let name: String
        let fg: [CGFloat]
        let detail: [CGFloat]
        let isTemplate: Bool
    }
    private static var iconCache: [StatusIconCacheKey: NSImage] = [:]
    private var lastAppliedStatusIcon: (buttonID: ObjectIdentifier, key: StatusIconCacheKey, title: String, label: String)?
    /// True while the critical-flag badge pulse shows "!". Part of the
    /// applied-state cache key, so turning it off restores the count.
    var badgeFlashOn = false

    private static func iconKey(_ name: String, foreground: NSColor, detail: NSColor, isTemplate: Bool) -> StatusIconCacheKey {
        func rgba(_ c: NSColor) -> [CGFloat] {
            let s = c.usingColorSpace(.sRGB) ?? c
            return [s.redComponent, s.greenComponent, s.blueComponent, s.alphaComponent]
        }
        return StatusIconCacheKey(name: name, fg: rgba(foreground), detail: rgba(detail), isTemplate: isTemplate)
    }

    static func colors(for tone: StatusPresentation.Tone) -> (foreground: NSColor, detail: NSColor) {
        switch tone {
        case .neutral: return (.systemGray, .white)
        case .attention: return (.systemYellow, .black)
        case .brand: return (statusTint, .white)
        }
    }

    /// Renders `state.statusPresentation`. needsAttention is the /posture
    /// verdict the hero and console use, so an acknowledged flag or resolved
    /// incident does not keep the warning lit.
    func applyStatusIcon(to button: NSStatusBarButton) {
        let presentation = state.statusPresentation
        let name = presentation.glyph.rawValue
        let (foreground, detail) = Self.colors(for: presentation.tone)
        let title = presentation.title(flashOn: badgeFlashOn)
        let key = Self.iconKey(name, foreground: foreground, detail: detail, isTemplate: presentation.isTemplate)
        let buttonID = ObjectIdentifier(button)
        if let last = lastAppliedStatusIcon, last.buttonID == buttonID, last.key == key,
           last.title == title, last.label == presentation.label, button.image != nil {
            return
        }
        button.image = Self.statusIcon(name, foreground: foreground, detail: detail, isTemplate: presentation.isTemplate)
        if badgeFlashOn {
            button.attributedTitle = NSAttributedString(string: title, attributes: [.foregroundColor: NSColor.systemYellow])
        } else {
            button.title = title
        }
        button.toolTip = presentation.label
        button.setAccessibilityLabel(presentation.label)
        lastAppliedStatusIcon = (buttonID, key, title, presentation.label)
    }

    static func statusIcon(
        _ name: String,
        foreground: NSColor = statusTint,
        detail: NSColor = .white,
        isTemplate: Bool = false
    ) -> NSImage? {
        let key = iconKey(name, foreground: foreground, detail: detail, isTemplate: isTemplate)
        if let cached = iconCache[key] {
            return cached
        }
        // A status bar may render an SF Symbol as a monochrome template even
        // after isTemplate is cleared. Supply actual RGBA pixels instead.
        guard let bitmap = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: 36, pixelsHigh: 36,
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
            isPlanar: false, colorSpaceName: .deviceRGB,
            bytesPerRow: 0, bitsPerPixel: 0
        ), let context = NSGraphicsContext(bitmapImageRep: bitmap) else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        let scale = NSAffineTransform()
        scale.scale(by: 2)
        scale.concat()
        (isTemplate ? NSColor.black : foreground).setFill()
        let shield = NSBezierPath()
        shield.move(to: NSPoint(x: 9, y: 16.6))
        shield.curve(to: NSPoint(x: 16.2, y: 13.8), controlPoint1: NSPoint(x: 11.2, y: 16.6), controlPoint2: NSPoint(x: 14.4, y: 15.7))
        shield.line(to: NSPoint(x: 16.2, y: 8.5))
        shield.curve(to: NSPoint(x: 9, y: 1.2), controlPoint1: NSPoint(x: 16.2, y: 5.3), controlPoint2: NSPoint(x: 12.6, y: 2.4))
        shield.curve(to: NSPoint(x: 1.8, y: 8.5), controlPoint1: NSPoint(x: 5.4, y: 2.4), controlPoint2: NSPoint(x: 1.8, y: 5.3))
        shield.line(to: NSPoint(x: 1.8, y: 13.8))
        shield.curve(to: NSPoint(x: 9, y: 16.6), controlPoint1: NSPoint(x: 3.6, y: 15.7), controlPoint2: NSPoint(x: 6.8, y: 16.6))
        shield.close()
        shield.fill()
        if isTemplate {
            context.compositingOperation = .destinationOut
            NSColor.black.setStroke()
            NSColor.black.setFill()
        } else {
            detail.setStroke()
        }
        let mark = NSBezierPath()
        mark.lineWidth = 2.1
        mark.lineCapStyle = .round
        mark.lineJoinStyle = .round
        if name == "pause.shield.fill" {
            for x in [7.0, 11.0] {
                mark.move(to: NSPoint(x: x, y: 6.8))
                mark.line(to: NSPoint(x: x, y: 11.4))
            }
        } else if name == "exclamationmark.shield.fill" {
            mark.move(to: NSPoint(x: 9, y: 7.9))
            mark.line(to: NSPoint(x: 9, y: 11.9))
        } else if name == "shield.slash" {
            mark.move(to: NSPoint(x: 5.2, y: 5.0))
            mark.line(to: NSPoint(x: 12.8, y: 12.6))
        } else {
            mark.move(to: NSPoint(x: 5.4, y: 8.8))
            mark.line(to: NSPoint(x: 7.8, y: 6.4))
            mark.line(to: NSPoint(x: 12.7, y: 11.2))
        }
        mark.stroke()
        if name == "exclamationmark.shield.fill" {
            if !isTemplate { detail.setFill() }
            NSBezierPath(ovalIn: NSRect(x: 8, y: 5.1, width: 2, height: 2)).fill()
        }
        context.flushGraphics()
        NSGraphicsContext.restoreGraphicsState()
        let image = NSImage(size: NSSize(width: 18, height: 18))
        image.addRepresentation(bitmap)
        image.isTemplate = isTemplate
        iconCache[key] = image
        return image
    }

    // MARK: - Critical-flag badge pulse

    private var flashTask: Task<Void, Never>?

    /// Briefly alternate the status-item title between "!" and nothing, then
    /// restore the steady-state icon. A critical flag means a secret may have
    /// just left the machine — the menu bar must pull the eye even with the
    /// popover closed, without a permanent angry badge.
    private func flashStatusBadge() {
        flashTask?.cancel()
        flashTask = Task { @MainActor [weak self] in
            guard let self else { return }
            for i in 0..<6 {
                if Task.isCancelled { break }
                self.badgeFlashOn = (i % 2 == 0)
                self.updateStatusIcon()
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
            self.badgeFlashOn = false
            self.updateStatusIcon()
        }
    }

    // MARK: - Notifications

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let action = response.actionIdentifier
        let target = NotificationManager.terminateTarget(from: response.notification.request.content.userInfo)
        Task { @MainActor in
            self.handleNotificationAction(action, target: target)
        }
        completionHandler()
    }

    /// A banner never terminates anything by itself. "Terminate session…"
    /// opens the popover on the same confirmation the session card uses,
    /// carrying the process start time so the daemon rejects a reused PID.
    /// Older banners without verified identity go to the console for review.
    func handleNotificationAction(_ action: String, target: TerminateTarget?) {
        switch action {
        case NotificationManager.terminateAction:
            guard let target else {
                state.openDashboard()
                return
            }
            state.requestTerminate(target)
            showPopover()
        case NotificationManager.openAction, UNNotificationDefaultActionIdentifier:
            state.openDashboard()
        default:
            break
        }
    }

    private func showPopover() {
        guard let button = statusItem?.button else { return }
        NSApp.activate(ignoringOtherApps: true)
        if !popover.isShown { togglePopover(button) }
    }

    // MARK: - Right-click actions

    @objc private func pauseClicked() { state.togglePause() }

    @objc private func settingsClicked() { SettingsWindowController.shared.show() }

    @objc private func setupClicked() { OnboardingWindowController.shared.show() }

    @objc private func doctorClicked() {
        SettingsWindowController.shared.show(tab: .telemetry)
        Task { await SetupManager.shared.runDoctor() }
    }

    @objc private func quitClicked() { NSApp.terminate(nil) }

    @objc private func uninstallClicked() {
        if SetupManager.shared.confirmUninstall() {
            NSApp.terminate(nil)
        }
    }
}
