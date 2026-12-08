import Foundation

/// G0R-02: the terminal answers "who are you?" questions (device attributes, version, colours).
/// A tab that was not on screen answers late, when its view first draws, long after the server
/// stopped waiting; the answer then lands in the shell as typed text. Answers are passed on only
/// while a question from the server is recent.
public enum TerminalReplies {
    /// Seconds an answer may follow its question. tmux waits about one second.
    public static let window: TimeInterval = 2

    /// Server output that asks one of these questions: CSI c, CSI 0 c, CSI > c, CSI > 0 c,
    /// CSI > q (version), OSC 10/11/12 ; ? (colours).
    public static func asks(_ out: [UInt8]) -> Bool {
        var i = 0
        while i + 2 < out.count {
            if out[i] == 0x1B {
                if out[i + 1] == 0x5B {   // CSI
                    var j = i + 2
                    if j < out.count, out[j] == 0x3E { j += 1 }            // >
                    while j < out.count, out[j] == 0x30 { j += 1 }         // 0
                    if j < out.count, out[j] == 0x63 { return true }       // c
                    if j < out.count, out[j] == 0x71, out[i + 2] == 0x3E { return true }   // > q
                } else if out[i + 1] == 0x5D, i + 5 < out.count, out[i + 2] == 0x31,
                          (0x30...0x32).contains(out[i + 3]), out[i + 4] == 0x3B, out[i + 5] == 0x3F {
                    return true   // OSC 1x;?
                }
            }
            i += 1
        }
        return false
    }

    /// Bytes from the terminal that are only such answers: CSI ? … c, CSI > … c, DCS > | … ST,
    /// OSC 1x;rgb:… . Keys never look like this.
    public static func isAnswer(_ b: [UInt8]) -> Bool {
        guard b.count >= 4, b[0] == 0x1B else { return false }
        switch b[1] {
        case 0x5B:   // CSI ? or > ... c
            guard b[2] == 0x3F || b[2] == 0x3E else { return false }
            return b.contains(0x63) && b.dropFirst(3).allSatisfy { (0x30...0x39).contains($0) || $0 == 0x3B || $0 == 0x63 || $0 == 0x1B || $0 == 0x5B || $0 == 0x3F || $0 == 0x3E }
        case 0x50:   // DCS > |
            return b[2] == 0x3E && b[3] == 0x7C
        case 0x5D:   // OSC 1x;rgb:
            return b.count > 8 && b[2] == 0x31 && Array(b[4...8]) == Array(";rgb:".utf8)
        default: return false
        }
    }
}
