import Foundation

/// "Pair your Mac" (Build 2, F100 2026-12-06): one line the user pastes into Terminal on their
/// computer. It adds this device's public key to ~/.ssh/authorized_keys if it isn't there, checks
/// Remote Login (Mac), lists the agent tools it finds, then hands back a vshell://add link with
/// the address, user name, computer name, host-key fingerprint and the one-time code the phone put
/// in the line: on a Mac through the clipboard (Universal Clipboard carries it to the phone),
/// elsewhere printed. No sudo, no download, nothing sent over the network. The phone never sees
/// the computer's password.
public enum PairingLine {
    /// The only key text allowed into the line: `ssh-ed25519 <base64> <comment>` from KeyManager.
    /// Anything else (quotes, `$`, `;`) is refused so the line can't be turned into a command.
    public static func isSafeKey(_ key: String) -> Bool {
        key.range(of: #"^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]{1,64})?$"#,
                  options: .regularExpression) != nil
    }

    /// What the computer prints (F100 copy). The app's Help quotes these.
    public enum Says {
        public static let title = "v-Shell pairing"
        public static let keyAdded = "OK  Added this iPhone's key"
        public static let keyThere = "OK  This iPhone's key was already added"
        public static let remoteLoginOn = "OK  Remote Login is on"
        public static let remoteLoginOff = "!!  Remote Login is off. System Settings is opening.\n    Turn on Remote Login, then paste this line again."
        public static let noTmux = "--  tmux not found (optional)"
        public static let userName = "Your user name:"
        public static let done = "Done. Go back to v-Shell and tap Paste."
        public static let linkBelow = "Done. Open this link on your iPhone, or paste it in v-Shell:"
        public static let cantWrite = "!!  v-Shell could not add its key to ~/.ssh/authorized_keys."
    }

    /// nil when the key or code isn't one v-Shell made.
    public static func command(publicKey: String, code: String) -> String? {
        let key = publicKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isSafeKey(key), PairingCode.isWellFormed(code) else { return nil }
        // printf with \047 for apostrophes: the script sits in single quotes.
        func say(_ s: String) -> String {
            // The message is the format string itself (none holds a %), so \047 and \n are expanded.
            "printf \"" + s.replacingOccurrences(of: "'", with: "\\047").replacingOccurrences(of: "\n", with: "\\n") + "\\n\""
        }
        // POSIX sh, run with the key as $1 so the script has no quoting to get wrong. Works from
        // zsh, bash and sh. Statements are joined with "; " into one line.
        let script = [
            #"k="$1"; d="$HOME/.ssh"; a="$d/authorized_keys""#,
            say(Says.title),
            #"mkdir -p "$d" && chmod 700 "$d" && touch "$a" && chmod 600 "$a" || { "# + say(Says.cantWrite) + "; exit 1; }",
            // A file without a final newline would glue our key onto the last one (audit L-2).
            #"[ -s "$a" ] && [ -n "$(tail -c1 "$a")" ] && echo >> "$a""#,
            // A failed append stops here: never say Done when the key isn't there (audit 2026-12-06 L-3).
            #"if grep -qxF "$k" "$a"; then "# + say(Says.keyThere) + #"; elif printf "%s\n" "$k" >> "$a"; then "# + say(Says.keyAdded)
                + "; else " + say(Says.cantWrite) + "; exit 1; fi",
            #"if [ "$(uname)" = Darwin ]; then { nc -z -G 2 127.0.0.1 22 >/dev/null 2>&1 || { open "x-apple.systempreferences:com.apple.Sharing-Settings.extension"; "#
                + say(Says.remoteLoginOff) + #"; exit 1; }; }; "# + say(Says.remoteLoginOn)
                + #"; h="$(scutil --get LocalHostName).local"; n="$(scutil --get ComputerName)"; else h="$(hostname -s)"; n="$h"; fi"#,
            #"f="$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk "{print \$2}")""#,
            #"PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$HOME/.npm-global/bin"; t="""#,
            #"for x in claude codex tmux; do command -v "$x" >/dev/null 2>&1 && t="$t${t:+,}$x"; done"#,
            #"case ",$t," in *,tmux,*) ;; *) "# + say(Says.noTmux) + ";; esac",
            #"e() { printf %s "$1" | od -An -tx1 | tr -d " \n" | sed "s/\(..\)/%\1/g"; }"#,
            #"u="$(id -un)"; l="vshell://add?host=$(e "$h")&user=$(e "$u")&name=$(e "$n")&fp=$(e "$f")&tools=$t&p=\#(code)""#,
            #"printf "%s %s\n" ""# + Says.userName + #"" "$u""#,
            #"if command -v pbcopy >/dev/null 2>&1; then printf %s "$l" | pbcopy; "# + say(Says.done) + "; else " + say(Says.linkBelow) + #"; echo "$l"; fi"#,
        ].joined(separator: "; ")
        guard !script.contains("'") else { return nil }
        return "sh -c '\(script)' v-shell '\(key)'"
    }
}

/// The one-time code that ties a pasted link to the line this phone made (F100 security lead):
/// without it, any web page could put a fake computer and fingerprint on the clipboard.
public enum PairingCode {
    /// No 0/O or 1/I/L: the user may read it aloud or type it.
    static let alphabet = Array("ABCDEFGHJKMNPQRSTUVWXYZ23456789")
    public static let lifetime: TimeInterval = 10 * 60

    public static func make() -> String {
        var g = SystemRandomNumberGenerator()
        return String((0..<8).map { _ in alphabet.randomElement(using: &g)! })
    }

    public static func isWellFormed(_ c: String) -> Bool { c.count == 8 && c.allSatisfy { alphabet.contains($0) } }
}

/// The link the pairing line hands back.
public struct PairingLink: Equatable, Sendable {
    public let host: Host
    public let fingerprint: String?
    /// Agent tools the computer has: "claude", "codex", "tmux".
    public let tools: [String]

    public enum Problem: Error, Equatable { case noLink, otherTry }

    /// Accepts only a vshell:// link carrying `code`, issued less than 10 minutes ago.
    public static func read(_ raw: String?, code: String?, issuedAt: Date?, now: Date = Date()) -> Result<PairingLink, Problem> {
        let s = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.hasPrefix("vshell://"), let host = SSHLinkParser.parse(s), let c = URLComponents(string: s) else { return .failure(.noLink) }
        let q = Dictionary((c.queryItems ?? []).map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { a, _ in a })
        guard let code, let issuedAt, let p = q["p"], p == code, now >= issuedAt,
              now.timeIntervalSince(issuedAt) < PairingCode.lifetime else { return .failure(.otherTry) }
        let tools = (q["tools"] ?? "").split(separator: ",").map(String.init).filter { ["claude", "codex", "tmux"].contains($0) }
        return .success(PairingLink(host: host, fingerprint: SSHLinkParser.fingerprint(in: s), tools: tools))
    }
}
