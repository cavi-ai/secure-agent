import AppKit
import XCTest
@testable import SecureAgentMenubar

/// The palette must read in both appearances, and status colour must keep
/// flowing through it rather than through raw system colours.
@MainActor
final class PaletteTests: XCTestCase {

    private func resolved(_ color: NSColor, in name: NSAppearance.Name) throws -> NSColor {
        let appearance = try XCTUnwrap(NSAppearance(named: name))
        var out: NSColor?
        appearance.performAsCurrentDrawingAppearance {
            out = color.usingColorSpace(.sRGB)
        }
        return try XCTUnwrap(out)
    }

    private func luminance(_ c: NSColor) -> Double {
        func channel(_ v: CGFloat) -> Double {
            let v = Double(v)
            return v <= 0.03928 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(c.redComponent) + 0.7152 * channel(c.greenComponent) + 0.0722 * channel(c.blueComponent)
    }

    private func contrast(_ a: NSColor, _ b: NSColor) -> Double {
        let (la, lb) = (luminance(a), luminance(b))
        return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
    }

    func testTextColorsMeetContrastOnTheWindowBackgroundInBothAppearances() throws {
        for appearance: NSAppearance.Name in [.aqua, .darkAqua] {
            let background = try resolved(.windowBackgroundColor, in: appearance)
            for (name, color) in Palette.textColors {
                let ratio = contrast(try resolved(color, in: appearance), background)
                XCTAssertGreaterThanOrEqual(ratio, 4.5, "\(name) is \(ratio):1 in \(appearance.rawValue)")
            }
        }
    }

    func testFilledStatusButtonsKeepTheirLabelReadable() throws {
        for appearance: NSAppearance.Name in [.aqua, .darkAqua] {
            let label = try resolved(Palette.onStatusFill, in: appearance)
            for (name, fill) in Palette.statusFills {
                let ratio = contrast(label, try resolved(fill, in: appearance))
                XCTAssertGreaterThanOrEqual(ratio, 4.5, "label on \(name) is \(ratio):1 in \(appearance.rawValue)")
            }
        }
    }

    func testEveryColorHasDistinctLightAndDarkVariants() throws {
        for (name, color) in Palette.textColors {
            let light = try resolved(color, in: .aqua)
            let dark = try resolved(color, in: .darkAqua)
            XCTAssertNotEqual(light, dark, "\(name) does not adapt to the appearance")
        }
    }

    /// Grep gate: raw status colours and forced dark appearance stay out of
    /// the app sources; Palette.swift is the one place colours are defined.
    func testSourcesUsePaletteAndFollowSystemAppearance() throws {
        let sources = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/SecureAgentMenubar")
        let files = try FileManager.default.contentsOfDirectory(at: sources, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" && $0.lastPathComponent != "Palette.swift" }
        XCTAssertGreaterThan(files.count, 20, "the gate must scan the real source directory")
        let banned = try NSRegularExpression(pattern:
            #"(?<![A-Za-z0-9_])\.(red|green|orange|yellow)\b|accentColor|preferredColorScheme\(\.dark\)|NSAppearance\(named: *\.darkAqua\)"#)
        var hits: [String] = []
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            for (i, line) in text.components(separatedBy: "\n").enumerated() {
                let code = line.components(separatedBy: "//").first ?? line
                let range = NSRange(code.startIndex..., in: code)
                if banned.firstMatch(in: code, range: range) != nil {
                    hits.append("\(file.lastPathComponent):\(i + 1): \(line.trimmingCharacters(in: .whitespaces))")
                }
            }
        }
        XCTAssertEqual(hits, [], "route colours through Palette and follow the system appearance")
    }
}
