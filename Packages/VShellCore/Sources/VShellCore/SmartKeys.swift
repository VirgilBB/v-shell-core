import Foundation

/// Keys in the row above the on-screen keyboard.
public enum SmartKey: String, Codable, CaseIterable, Identifiable, Sendable {
    case esc, tab, ctrl, alt, up, down, left, right, pipe, tilde, slash, dash, paste, snippets
    /// Opens the Commands sheet (recent, saved, folders, learn). Words, not an icon: first-time
    /// users can't decode a lightning bolt.
    case commands
    /// Ctrl-C, named for what it does.
    case stop
    /// ESC CR: a new line without sending in Claude Code and most AI CLIs (what Shift-Enter
    /// binds to). Harmless in a plain shell; Ctrl-J would run the line there.
    case newline
    /// Ctrl-L.
    case clear
    /// Text size control (A− / A+), not a byte.
    case textSize

    public var id: String { rawValue }
    /// "All keys" set (user can reorder).
    public static let defaultOrder: [SmartKey] = [.stop, .esc, .tab, .ctrl, .up, .down, .left, .right, .newline, .paste, .tilde, .slash, .pipe, .dash, .alt, .clear, .textSize, .commands]
    /// "Basic" set: fixed, the keys most people need (F100 consult 2026-11-15).
    public static let basicOrder: [SmartKey] = [.stop, .esc, .up, .down, .newline, .tab, .paste, .textSize, .commands]

    public var label: String {
        switch self {
        case .esc: return "esc"; case .tab: return "tab"; case .ctrl: return "ctrl"; case .alt: return "alt"
        case .up: return "↑"; case .down: return "↓"; case .left: return "←"; case .right: return "→"
        case .pipe: return "|"; case .tilde: return "~"; case .slash: return "/"; case .dash: return "-"
        case .paste: return "Paste"; case .snippets: return "⚡︎"
        case .commands: return "Commands"; case .stop: return "Stop"
        case .newline: return "New line"; case .clear: return "Clear"; case .textSize: return "Aa"
        }
    }
    /// Keys whose label is a word (SF semibold), not a symbol (mono).
    public var isWord: Bool { [.stop, .commands, .newline, .clear, .paste].contains(self) }

    public var accessibilityName: String {
        switch self {
        case .stop: return "Stop, Control C"; case .esc: return "Escape"; case .tab: return "Tab"
        case .ctrl: return "Control, sticky"; case .alt: return "Alt, sticky"
        case .up: return "Up arrow"; case .down: return "Down arrow"; case .left: return "Left arrow"; case .right: return "Right arrow"
        case .pipe: return "Pipe"; case .tilde: return "Tilde"; case .slash: return "Slash"; case .dash: return "Dash"
        case .paste: return "Paste"; case .snippets, .commands: return "Commands"
        case .newline: return "New line without sending"; case .clear: return "Clear screen, Control L"
        case .textSize: return "Text size"
        }
    }

    /// Pop-up explainer (title, body): first taps of each key and on long-press.
    public var explainer: (title: String, body: String) {
        switch self {
        case .stop: return ("Stop (Ctrl-C)", "Stops the running command. In Claude Code, use esc instead.")
        case .esc: return ("Escape", "Interrupts an AI answer. Closes menus and edit modes.")
        case .newline: return ("New line", "Starts a new line without sending. Return sends.")
        case .tab: return ("Tab", "Finishes a file or command name for you.")
        case .up, .down, .left, .right: return ("Arrows", "Earlier commands, or move through a list. Hold to repeat.")
        case .paste: return ("Paste", "Pastes what you copied.")
        case .clear: return ("Clear (Ctrl-L)", "Clears the screen. Nothing is lost.")
        case .ctrl: return ("Control is on", "The next letter becomes Ctrl-letter. ctrl then c = Stop.")
        case .alt: return ("Alt is on", "The next key is sent with Alt (Option).")
        case .tilde: return ("~ Home folder", "Short for your home folder, like ~/Documents.")
        case .slash: return ("/ Folder separator", "Separates folders in a path.")
        case .pipe: return ("| Pipe", "Sends one command's output to another.")
        case .dash: return ("- Dash", "Starts options, like ls -l.")
        case .textSize: return ("Text size", "Make the text bigger or smaller. You can also pinch.")
        case .commands, .snippets: return ("Commands", "Saved and recent commands, and a cheat sheet.")
        }
    }
    public var isModifier: Bool { self == .ctrl || self == .alt }

    /// Bytes for plain keys. `applicationCursor` mirrors DECCKM (vim, less, claude).
    public func bytes(applicationCursor: Bool = false) -> [UInt8]? {
        let csi: [UInt8] = applicationCursor ? [0x1B, 0x4F] : [0x1B, 0x5B]
        switch self {
        case .esc: return [0x1B]
        case .tab: return [0x09]
        case .up: return csi + [0x41]
        case .down: return csi + [0x42]
        case .right: return csi + [0x43]
        case .left: return csi + [0x44]
        case .pipe: return Array("|".utf8)
        case .tilde: return Array("~".utf8)
        case .slash: return Array("/".utf8)
        case .dash: return Array("-".utf8)
        case .stop: return [0x03]
        case .newline: return [0x1B, 0x0D]
        case .clear: return [0x0C]
        case .ctrl, .alt, .paste, .snippets, .commands, .textSize: return nil
        }
    }

    /// Ctrl+<char>: a-z and @[\]^_ map to 0x00-0x1F, ? maps to DEL.
    public static func control(_ c: Character) -> UInt8? {
        guard let a = c.lowercased().unicodeScalars.first?.value, c.unicodeScalars.count == 1 else { return nil }
        switch a {
        case 0x61...0x7A: return UInt8(a - 0x60)
        case 0x40, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F: return UInt8(a & 0x1F)
        case 0x20: return 0x00
        case 0x3F: return 0x7F
        default: return nil
        }
    }

    /// Alt = ESC prefix (xterm meta-sends-escape).
    public static func alt(_ bytes: [UInt8]) -> [UInt8] { [0x1B] + bytes }

    /// Persisted order from settings; unknown values dropped, missing keys appended.
    public static func order(from raw: [String]) -> [SmartKey] {
        var seen = Set<SmartKey>(); var out: [SmartKey] = []
        // Orders saved before Commands/Stop existed get them in front; the old snippets key is
        // replaced by Commands.
        let raw = raw.map { $0 == SmartKey.snippets.rawValue ? SmartKey.commands.rawValue : $0 }
        if !raw.isEmpty, !raw.contains(SmartKey.commands.rawValue) { out = [.stop, .esc]; seen = [.stop, .esc] }
        for r in raw { if let k = SmartKey(rawValue: r), !seen.contains(k) { out.append(k); seen.insert(k) } }
        for k in defaultOrder where !seen.contains(k) { out.append(k) }
        return out
    }
}
