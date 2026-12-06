import Foundation

/// Before re-attaching a tab, ask the computer whether its tmux session still exists and when it
/// last started. tmux `new-session -A` quietly makes a new, empty session after a restart, and the
/// app used to say "Back where you left off" over it (owner 2026-12-06: "my latest vshell window
/// was wiped yet again. why?"). Read-only; runs on the same connection, before the shell opens.
public enum SessionProbe {
    public static func command(session: String) -> String {
        let s = RemoteCommands.sanitizeSessionName(session)
        return "PATH=\"$PATH:/opt/homebrew/bin:/usr/local/bin\"; "
            + "if command -v tmux >/dev/null 2>&1; then tmux has-session -t =\(s) 2>/dev/null && echo VSHELL_OLD || echo VSHELL_NEW; "
            + "else echo VSHELL_NOTMUX; fi; "
            + "sysctl -n kern.boottime 2>/dev/null || awk '/^btime/{print $2}' /proc/stat 2>/dev/null"
    }

    public enum Session: Equatable, Sendable { case existed, new, noTmux, unknown }

    public struct Result: Equatable, Sendable {
        public let session: Session
        /// When the computer last started, if it said.
        public let bootedAt: Date?
        public init(session: Session, bootedAt: Date?) { self.session = session; self.bootedAt = bootedAt }
    }

    /// macOS: `{ sec = 1765020000, usec = 0 } Sun Dec  6 ...`; Linux: a bare epoch from /proc/stat.
    public static func parse(_ output: String) -> Result {
        let lines = output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        let session: Session = lines.contains("VSHELL_OLD") ? .existed
            : lines.contains("VSHELL_NEW") ? .new
            : lines.contains("VSHELL_NOTMUX") ? .noTmux : .unknown
        var boot: Date?
        for l in lines {
            if let r = l.range(of: #"sec = (\d+)"#, options: .regularExpression),
               let n = Double(l[r].dropFirst(6)) { boot = Date(timeIntervalSince1970: n); break }
            if l.allSatisfy(\.isNumber), let n = Double(l), n > 1_000_000_000 { boot = Date(timeIntervalSince1970: n); break }
        }
        return Result(session: session, bootedAt: boot)
    }

    /// The tab expected its old session and got a new one. "restarted" only when the computer's
    /// start time is after we last saw the session; otherwise the session ended some other way.
    public static func endedText(name: String, bootedAt: Date?, lastSeen: Date?, now: Date = Date()) -> (title: String, body: String) {
        let body = "Its sessions closed, so this is a new one. Your files on \(name) are safe."
        if let b = bootedAt, b > (lastSeen ?? .distantPast), b <= now {
            let mins = Int(now.timeIntervalSince(b) / 60)
            let ago = mins < 1 ? "just now" : mins < 60 ? "\(mins) min ago"
                : mins < 48 * 60 ? "\(mins / 60) h ago" : "\(mins / 1440) days ago"
            return ("\(name) restarted \(ago)", body)
        }
        return ("\(name)'s session ended", "The earlier session closed, so this is a new one. Your files on \(name) are safe.")
    }

    public enum Agent: String, CaseIterable, Sendable {
        case claude, codex
        /// Checked against the CLIs 2026-12-06: `claude --continue`, `codex resume --last`.
        public var resumeCommand: String { self == .claude ? "claude --continue" : "codex resume --last" }
        public var resumeLabel: String { self == .claude ? "Pick up last Claude chat" : "Resume last Codex chat" }
    }

    /// The agent a command line starts, judged by its last part (`cd ~/app && claude` -> claude).
    public static func agent(in line: String) -> Agent? {
        let last = lastPart(line)
        let first = last.split(separator: " ").first.map(String.init) ?? ""
        return Agent(rawValue: (first as NSString).lastPathComponent)
    }

    /// The startup command, resuming instead of starting fresh: `cd ~/app && claude` ->
    /// `cd ~/app && claude --continue`. nil when the startup command doesn't end with an agent.
    public static func resumeVariant(of startup: String, agent: Agent) -> String? {
        let line = startup.trimmingCharacters(in: .whitespacesAndNewlines)
        guard self.agent(in: line) == agent else { return nil }
        let last = lastPart(line)
        guard let r = line.range(of: last, options: .backwards) else { return nil }
        let words = last.split(separator: " ").map(String.init)
        let resumed: String
        switch agent {
        case .claude: resumed = ([words[0], "--continue"] + words.dropFirst().filter { $0 != "--continue" && $0 != "-c" }).joined(separator: " ")
        case .codex: resumed = words[0] + " resume --last"
        }
        return line.replacingCharacters(in: r, with: resumed)
    }

    /// Agents worth offering after a restart: the one the startup command runs, then any the user
    /// sent from v-Shell on this computer. Never more than two buttons.
    public static func resumable(recent: [String], startup: String) -> [Agent] {
        var out: [Agent] = []
        for line in [startup] + recent { if let a = agent(in: line), !out.contains(a) { out.append(a) } }
        return out
    }

    private static func lastPart(_ line: String) -> String {
        let parts = line.components(separatedBy: "&&").flatMap { $0.components(separatedBy: ";") }
        return (parts.last ?? line).trimmingCharacters(in: .whitespaces)
    }
}
