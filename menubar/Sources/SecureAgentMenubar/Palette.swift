import AppKit
import SwiftUI

/// App palette, shared by every surface (popover, sheets, settings, guard
/// prompt). Every colour has a light and a dark variant and resolves at draw
/// time, so the app follows the system appearance. Light variants keep at
/// least 4.5:1 against the light window background, dark variants at least
/// 4.5:1 against the dark one (PaletteTests checks this).
///
/// Status colour goes through here, never raw `.red/.green/.orange/.yellow`
/// (PaletteTests fails otherwise).
enum Palette {
    static func dynamic(_ name: String, light: NSColor, dark: NSColor) -> NSColor {
        NSColor(name: NSColor.Name("SecureAgent.\(name)")) { appearance in
            appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
        }
    }

    private static func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat) -> NSColor {
        NSColor(srgbRed: r, green: g, blue: b, alpha: 1)
    }

    /// Brand text and icon colour (the console's indigo).
    static let brand = dynamic("brand", light: rgb(0.33, 0.27, 0.80), dark: rgb(0.67, 0.65, 1.00))
    /// Filled brand buttons; white text on both variants.
    static let brandAction = dynamic("brandAction", light: rgb(0.33, 0.27, 0.80), dark: rgb(0.40, 0.35, 0.87))
    static let ok = dynamic("ok", light: rgb(0.00, 0.45, 0.24), dark: rgb(0.30, 0.80, 0.55))
    static let warn = dynamic("warn", light: rgb(0.62, 0.33, 0.00), dark: rgb(0.96, 0.62, 0.20))
    static let bad = dynamic("bad", light: rgb(0.75, 0.10, 0.22), dark: rgb(1.00, 0.45, 0.52))
    static let info = dynamic("info", light: rgb(0.05, 0.40, 0.75), dark: rgb(0.40, 0.70, 1.00))
    /// Text on a filled ok/bad/warn button: white on the dark light-mode
    /// fills, near-black on the bright dark-mode fills.
    static let onStatusFill = dynamic("onStatusFill", light: .white, dark: rgb(0.063, 0.067, 0.078))
    /// The dim-but-visible text tier between .tertiary and .secondary.
    static let tertiaryText = dynamic("tertiaryText", light: NSColor(white: 0.40, alpha: 1),
                                      dark: NSColor(white: 0.62, alpha: 1))

    /// Colours that carry meaning as text or icons, checked for contrast.
    static let textColors: [(name: String, color: NSColor)] = [
        ("brand", brand), ("ok", ok), ("warn", warn), ("bad", bad), ("info", info), ("tertiaryText", tertiaryText),
    ]
    /// Fills that carry `onStatusFill` text.
    static let statusFills: [(name: String, color: NSColor)] = [("ok", ok), ("bad", bad), ("warn", warn)]
}

/// Both Color and ShapeStyle surfaces are covered so `.brand` works in either
/// inference position (foregroundStyle/tint/foregroundStyle(Color)).
extension Color {
    static let brand = Color(nsColor: Palette.brand)
    static let brandAction = Color(nsColor: Palette.brandAction)
    static let ok = Color(nsColor: Palette.ok)
    static let warn = Color(nsColor: Palette.warn)
    static let bad = Color(nsColor: Palette.bad)
    static let info = Color(nsColor: Palette.info)
    static let onStatusFill = Color(nsColor: Palette.onStatusFill)
    static let tertiaryText = Color(nsColor: Palette.tertiaryText)
    /// The system window background, for surfaces that need an opaque fill.
    static let windowBackground = Color(nsColor: .windowBackgroundColor)
}

/// Uses the same packaged artwork as Finder and the console.
struct AppBrandMark: View {
    var size: CGFloat = 36

    var body: some View {
        Image(nsImage: NSApp.applicationIconImage)
            .resizable()
            .interpolation(.high)
            .scaledToFit()
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

extension ShapeStyle where Self == Color {
    static var brand: Color { .brand }
    static var ok: Color { .ok }
    static var warn: Color { .warn }
    static var bad: Color { .bad }
    static var info: Color { .info }
}
