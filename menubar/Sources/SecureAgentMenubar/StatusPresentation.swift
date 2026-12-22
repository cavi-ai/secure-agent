import Foundation

/// What the status item says, derived from app state alone so the icon,
/// title, tooltip and accessibility label can never disagree.
///
/// Priority: disconnected, paused, needs attention, agents monitored,
/// protected. Disconnected wins over paused because pausing silences alerts
/// only; a dead daemon means nothing is monitored, and that is the more
/// important truth to show.
struct StatusPresentation: Equatable {
    enum Glyph: String {
        case disconnected = "shield.slash"
        case paused = "pause.shield.fill"
        case attention = "exclamationmark.shield.fill"
        case protected = "checkmark.shield.fill"
    }

    /// The colour family the icon is drawn in.
    enum Tone: Equatable {
        case neutral
        case attention
        case brand
    }

    let glyph: Glyph
    let tone: Tone
    /// Agent count shown beside the icon; empty when no count applies.
    let count: String
    /// Accessibility label and tooltip.
    let label: String

    /// Normal and paused states use native macOS template glyphs; attention and
    /// disconnected states keep explicit semantic colors.
    var isTemplate: Bool {
        glyph == .protected || glyph == .paused
    }

    static let appName = "Secure Agent"

    static func make(connected: Bool, isPaused: Bool, needsAttention: Bool, activeAgents: Int?) -> StatusPresentation {
        if !connected {
            return StatusPresentation(glyph: .disconnected, tone: .neutral, count: "",
                                      label: "\(appName) — disconnected")
        }
        if isPaused {
            return StatusPresentation(glyph: .paused, tone: .neutral, count: "",
                                      label: "\(appName) — paused")
        }
        if needsAttention {
            return StatusPresentation(glyph: .attention, tone: .attention, count: "",
                                      label: "\(appName) — needs your attention")
        }
        if let n = activeAgents, n > 0 {
            let noun = n == 1 ? "agent" : "agents"
            return StatusPresentation(glyph: .protected, tone: .brand, count: " \(n)",
                                      label: "\(appName) — \(n) \(noun) monitored")
        }
        return StatusPresentation(glyph: .protected, tone: .brand, count: "",
                                  label: "\(appName) — protected")
    }

    /// The text beside the icon. While the critical-flag badge flashes on,
    /// "!" replaces the count; when it turns off the count returns.
    func title(flashOn: Bool) -> String {
        flashOn ? " !" : count
    }
}

extension AppState {
    var statusPresentation: StatusPresentation {
        StatusPresentation.make(connected: connected, isPaused: isPaused,
                                needsAttention: needsAttention, activeAgents: status?.activeAgents)
    }
}
