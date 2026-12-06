import Foundation

/// Smooths iOS dictation in the terminal (owner 2026-12-04: "the screen is flashing repeatedly
/// following every input"). Each time dictation refines its guess, SwiftTerm erases the whole
/// phrase with backspaces and types it again, so the program on the computer redraws the line
/// over and over. This keeps what the computer already has and sends only the change:
/// "hello" -> "hello world" goes out as " world", not 5 backspaces + "hello world".
///
/// Feed it each batch of bytes the terminal wants to send (one batch = one run-loop turn).
/// Ordinary typing (one key per batch) comes out byte for byte the same. Any control key, escape
/// sequence or 2 s pause ends the editable run, so nothing older than the current burst is touched.
public struct TypingDiff {
    private var sent: [Character] = []      // printable text sent in the current run
    private var last = Date.distantPast
    public static let idle: TimeInterval = 2

    public init() {}

    public mutating func process(_ batch: [UInt8], now: Date = Date()) -> [UInt8] {
        if now.timeIntervalSince(last) > Self.idle { sent = [] }
        last = now
        // Escape sequences (arrows, mouse reports, terminal replies) go out exactly as they are.
        if batch.contains(0x1B) { sent = []; return batch }
        var out: [UInt8] = []
        var target = sent
        var text: [UInt8] = []                // pending UTF-8 run, decoded as a whole

        func takeText() {
            guard !text.isEmpty else { return }
            target.append(contentsOf: String(decoding: text, as: UTF8.self))
            text = []
        }
        func flush() {
            takeText()
            var p = 0
            while p < sent.count, p < target.count, sent[p] == target[p] { p += 1 }
            out += Array(repeating: 0x7F, count: sent.count - p)
            out += Array(String(target[p...]).utf8)
            sent = target
        }

        for b in batch {
            if b == 0x7F {                     // backspace
                takeText()
                if target.isEmpty { flush(); out.append(0x7F); sent = []; target = [] }
                else { target.removeLast() }
            } else if b < 0x20 || b == 0x1B {  // Return, Tab, Ctrl keys, escape sequences
                flush(); out.append(b); sent = []; target = []
            } else {
                text.append(b)
            }
        }
        flush()
        return out
    }
}
