import SwiftUI

/// Waypoint's colors and shapes: a cobalt chessboard, and the cream case,
/// black glass and green light of an old portable television.
enum Look {
    static func color(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, alpha: 1)
        })
    }

    static let accent = color(0x0F55D4, 0x6FA8FF)
    static let paper = LinearGradient(colors: [color(0xF1F4FA, 0x0A1020), color(0xD9E2F2, 0x0D1A38)], startPoint: .top, endPoint: .bottom)
    static let wall = LinearGradient(colors: [color(0x1D6BEA, 0x1C5FD6), color(0x0D47BF, 0x0C3A9E), color(0x062466, 0x051C52)], startPoint: .topLeading, endPoint: .bottomTrailing)
    static let glow = LinearGradient(colors: [color(0x2F85FF, 0x3E8BFF), color(0x0D4CD0, 0x1455DA)], startPoint: .topLeading, endPoint: .bottomTrailing)
    static let bar = color(0xEAF0FA, 0x0D1530)
    static let card = color(0xFFFFFF, 0x182442)
    static let shell = LinearGradient(colors: [color(0xE4E2D8, 0xC9C7BC), color(0xC6C4B8, 0x9F9D93)], startPoint: .top, endPoint: .bottom)
    static let ink = Color(red: 0.15, green: 0.16, blue: 0.16)
    static let screen = LinearGradient(colors: [Color(red: 0.02, green: 0.025, blue: 0.04), Color(red: 0.06, green: 0.07, blue: 0.10)], startPoint: .top, endPoint: .bottom)
    static let light = Color(red: 0.45, green: 0.95, blue: 0.35)
    static let red = Color(red: 0.86, green: 0.16, blue: 0.15)
    /// The two kinds of squares.
    static let squares = [color(0x0F4FC6, 0x1552C4), color(0xDDE5F3, 0x33446E)]

    /// A picture from the app's Art folder.
    @MainActor static func art(_ name: String) -> NSImage {
        if let image = loaded[name] { return image }
        var url = Bundle.main.resourceURL?.appending(path: "Art/\(name)")
        #if DEBUG
        if url.map({ FileManager.default.fileExists(atPath: $0.path) }) != true { url = URL(fileURLWithPath: #filePath).appending(path: "../../../Resources/Art/\(name)").standardizedFileURL }
        #endif
        let image = url.flatMap(NSImage.init(contentsOf:)) ?? NSImage()
        loaded[name] = image
        return image
    }
    @MainActor private static var loaded: [String: NSImage] = [:]
}

extension Font {
    static let display = Font.system(size: 26, weight: .bold).width(.expanded)
    static let heading = Font.system(size: 15, weight: .semibold).width(.expanded)
}

struct PillButton: ButtonStyle {
    var isMain = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold)).lineLimit(1)
            .padding(.horizontal, 16).padding(.vertical, 8)
            .foregroundStyle(isMain ? .white : Look.accent)
            .floating(Capsule(), isMain ? AnyShapeStyle(Look.glow) : AnyShapeStyle(Look.card))
            .opacity(isEnabled ? (configuration.isPressed ? 0.75 : 1) : 0.45)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .contentShape(.capsule)
    }
}

/// A chess piece that stands for a kind of stop.
struct Piece: View {
    enum Kind: String { case pawn, rook, bishop, queen, king }
    enum Tone: String { case white, blue, red }
    let kind: Kind, tone: Tone

    var body: some View {
        Image(nsImage: Look.art("\(kind.rawValue)-\(tone.rawValue).png")).resizable().scaledToFit().accessibilityHidden(true)
    }
}

/// Turns off the list's own selection box, for rows that draw theirs.
/// Selecting with the arrow keys keeps working.
struct OwnSelection: NSViewRepresentable {
    final class Finder: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            var view = superview
            while let next = view, !(next is NSTableView) { view = next.superview }
            (view as? NSTableView)?.selectionHighlightStyle = .none
        }
    }
    func makeNSView(context: Context) -> Finder { Finder() }
    func updateNSView(_ view: Finder, context: Context) {}
}

/// The power switch: a metal lever in a black slot, up for on.
struct Lever: View {
    let phase: AppModel.Phase, action: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var place: CGFloat { switch phase { case .on: -28; case .off: 28; default: 0 } }

    var body: some View {
        VStack(spacing: 6) {
            Text("ON").opacity(phase == .on ? 1 : 0.55)
            Button(action: action) {
                ZStack {
                    Capsule().fill(LinearGradient(colors: [.black, Color(white: 0.16)], startPoint: .top, endPoint: .bottom))
                        .overlay(Capsule().strokeBorder(LinearGradient(colors: [.black.opacity(0.6), .white.opacity(0.55)], startPoint: .top, endPoint: .bottom), lineWidth: 1.5))
                    // The red sleeve the lever leaves behind when it is up.
                    Capsule().fill(Look.red).frame(width: 26, height: 56).offset(y: 14).opacity(phase == .off ? 0 : 1).mask(Capsule().padding(5))
                    Circle().fill(LinearGradient(colors: [Color(white: 0.98), Color(white: 0.62)], startPoint: .topLeading, endPoint: .bottomTrailing))
                        .overlay(Circle().strokeBorder(LinearGradient(colors: [.white, Color(white: 0.35)], startPoint: .top, endPoint: .bottom), lineWidth: 2))
                        .overlay(Circle().fill(phase == .off ? Color(white: 0.2) : Look.red).frame(width: 16, height: 16))
                        .frame(width: 38, height: 38).shadow(color: .black.opacity(0.5), radius: 5, y: 4).offset(y: place)
                }
                .frame(width: 48, height: 108).contentShape(.capsule)
            }
            .buttonStyle(.plain).disabled(phase == .stopping)
            .animation(reduceMotion ? nil : .spring(duration: 0.3, bounce: 0.3), value: phase)
            .help(phase == .off ? "Connect" : phase == .connecting ? "Cancel" : "Disconnect")
            .accessibilityLabel("VPN").accessibilityValue(phase == .off ? "Off" : phase == .on ? "On" : "Changing").accessibilityAddTraits(.isToggle)
            Text("OFF").opacity(phase == .off ? 1 : 0.55)
        }
        .font(.system(size: 11, weight: .semibold).width(.expanded)).foregroundStyle(Look.ink)
    }
}

/// The tuning scale: how long an answer takes, from quick on the left to slow.
struct Scale: View {
    let name: String, value: Double?
    private static let marks: [Double] = [10, 30, 100, 300, 1000]

    private func place(_ ms: Double) -> Double { min(1, max(0, (log10(max(ms, 5)) - log10(5)) / (log10(1500) - log10(5)))) }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Canvas { context, size in
                let bars = 60, lit = value.map(place) ?? 0
                for i in 0..<bars {
                    let at = Double(i) / Double(bars - 1), rect = CGRect(x: at * (size.width - 3), y: i % 5 == 0 ? 0 : 5, width: 3, height: size.height - (i % 5 == 0 ? 0 : 5))
                    context.fill(Path(roundedRect: rect, cornerRadius: 1), with: .color(value != nil && at <= lit ? Look.light : Look.light.opacity(0.16)))
                }
                if value != nil {
                    let x = lit * (size.width - 3)
                    context.fill(Path(roundedRect: CGRect(x: x, y: 0, width: 3, height: size.height), cornerRadius: 1), with: .color(.white))
                }
            }
            .frame(height: 20)
            GeometryReader { space in
                ForEach(Self.marks, id: \.self) { mark in
                    Text("\(Int(mark))").fixedSize().position(x: place(mark) * space.size.width, y: 6)
                }
            }
            .frame(height: 12)
            HStack { Text(name).lineLimit(1); Spacer(); Text(value.map { "\(Int($0.rounded())) ms" } ?? "– ms").foregroundStyle(Look.light) }
                .font(.system(size: 12, weight: .semibold).monospacedDigit())
        }
        .font(.system(size: 9, weight: .medium)).foregroundStyle(.white.opacity(0.7))
        .accessibilityElement(children: .ignore).accessibilityLabel(name).accessibilityValue(value.map { "\(Int($0.rounded())) milliseconds" } ?? "Not measured")
    }
}
