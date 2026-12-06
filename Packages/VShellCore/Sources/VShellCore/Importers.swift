import Foundation

/// Parses what people paste or scan: ssh://user@host:port, user@host, `ssh -p 2222 user@host`,
/// and QR payloads from server/setup.sh (vshell://add?host=..&user=..&port=..&name=..).
public enum SSHLinkParser {
    /// Host key fingerprint carried by a setup link (vshell://add?...&fp=SHA256:...), printed by
    /// setup.sh on the computer itself. Lets v-Shell verify the first connection with no prompt.
    public static func fingerprint(in raw: String) -> String? {
        guard raw.hasPrefix("vshell://"), let c = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              var fp = c.queryItems?.first(where: { $0.name == "fp" })?.value, fp.hasPrefix("SHA256:") else { return nil }
        fp = fp.replacingOccurrences(of: " ", with: "+")   // '+' read as a space in query strings
        return fp
    }

    /// `ssh -i key.pem ubuntu@host` from a provider's instructions: a key file is needed.
    public static func mentionsKeyFile(_ raw: String) -> Bool {
        raw.range(of: #"(^|\s)-i\s+\S+"#, options: .regularExpression) != nil
    }

    public static func parse(_ raw: String) -> Host? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }

        if s.hasPrefix("vshell://") || s.hasPrefix("ssh://") {
            guard let c = URLComponents(string: s) else { return nil }
            let q = Dictionary((c.queryItems ?? []).map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { a, _ in a })
            let host = (s.hasPrefix("vshell://") ? q["host"] : c.host) ?? ""
            let user = (s.hasPrefix("vshell://") ? q["user"] : c.user) ?? ""
            let port = (s.hasPrefix("vshell://") ? Int(q["port"] ?? "") : c.port) ?? 22
            guard !host.isEmpty, !user.isEmpty else { return nil }
            return Host(name: q["name"] ?? "", hostname: host, port: port, user: user)
        }

        // macOS Sharing > Remote Login shows a sentence: To log in to this computer remotely,
        // type "ssh ann@192.168.1.20". People copy all of it, with quotes and the full stop.
        s = s.replacingOccurrences(of: "\n", with: " ")
        for q in ["\u{201C}", "\u{201D}", "\u{2018}", "\u{2019}", "\"", "'", "`"] { s = s.replacingOccurrences(of: q, with: " ") }
        if !s.hasPrefix("ssh "), let r = s.range(of: #"(^|\s)ssh\s"#, options: [.regularExpression, .backwards]) {
            s = String(s[r.lowerBound...]).trimmingCharacters(in: .whitespaces)
        }

        // `ssh [-p N] user@host` or `user@host[:port]`
        var port = 22
        var tokens = s.split(separator: " ").map(String.init)
        if tokens.first == "ssh" { tokens.removeFirst() }
        var target: String?
        var i = 0
        while i < tokens.count {
            let t = tokens[i]
            if t == "-p", i + 1 < tokens.count { port = Int(tokens[i + 1]) ?? 22; i += 2; continue }
            if t.hasPrefix("-") { i += (t.count == 2 && i + 1 < tokens.count && "-i-l-o-F-J".contains(t)) ? 2 : 1; continue }
            if target == nil, t.contains("@") { target = t }  // the user@host word; ignore trailing words
            i += 1
        }
        guard var t = target?.trimmingCharacters(in: CharacterSet(charactersIn: ".,;:!?)")),
              let at = t.lastIndex(of: "@") else { return nil }
        let user = String(t[..<at]); t = String(t[t.index(after: at)...])
        if let colon = t.lastIndex(of: ":"), !t.contains("]"), t.filter({ $0 == ":" }).count == 1 {
            port = Int(t[t.index(after: colon)...]) ?? port; t = String(t[..<colon])
        }
        s = t.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard !user.isEmpty, !s.isEmpty else { return nil }
        return Host(hostname: s, port: port, user: user)
    }
}

/// Minimal ~/.ssh/config reader: Host, HostName, User, Port. Wildcard blocks are skipped.
public enum SSHConfigImporter {
    public static func parse(_ text: String, defaultUser: String = "") -> [Host] {
        var result: [Host] = []
        var alias: String?; var hostname: String?; var user: String?; var port = 22
        func flush() {
            if let a = alias, !a.contains("*"), !a.contains("?") {
                let h = Host(name: a, hostname: hostname ?? a, port: port, user: user ?? defaultUser)
                if h.validationError == nil { result.append(h) }
            }
            alias = nil; hostname = nil; user = nil; port = 22
        }
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" })
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased(); let value = parts[1].trimmingCharacters(in: .whitespaces)
            switch key {
            case "host": flush(); alias = value.split(separator: " ").first.map(String.init)
            case "hostname": hostname = value
            case "user": user = value
            case "port": port = Int(value) ?? 22
            default: break
            }
        }
        flush()
        return result
    }
}

public enum NetworkHint {
    /// Tailscale uses 100.64.0.0/10 and MagicDNS *.ts.net names.
    public static func isTailscale(_ host: String) -> Bool {
        let h = host.lowercased()
        if h.hasSuffix(".ts.net") { return true }
        let o = h.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4, o.allSatisfy({ (0...255).contains($0) }) else { return false }
        return o[0] == 100 && (64...127).contains(o[1])
    }

    public enum Kind: Equatable { case home, tailscale, publicAddress, unknown }

    /// Home network, Tailscale, or the public internet. Empty or bare names ("mini") are unknown.
    public static func kind(of host: String) -> Kind {
        let h = host.trimmingCharacters(in: .whitespaces).lowercased()
        if h.isEmpty { return .unknown }
        if isTailscale(h) { return .tailscale }
        if isPrivateLAN(h) || h == "localhost" || h.hasPrefix("127.") || h.hasPrefix("169.254.") { return .home }
        if !h.contains(".") && !h.contains(":") { return .unknown }   // bare LAN name
        if h.hasSuffix(".lan") || h.hasSuffix(".home") || h.hasSuffix(".internal") || h.hasSuffix(".home.arpa") { return .home }
        return .publicAddress
    }

    public static func isPrivateLAN(_ host: String) -> Bool {
        let o = host.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4 else { return host.lowercased().hasSuffix(".local") }
        return o[0] == 10 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (16...31).contains(o[1]))
    }

    /// Text shown when a connection can't be made.
    public static func unreachableAdvice(for host: String) -> String {
        if isTailscale(host) { return "This is a Tailscale address. Check that Tailscale is connected on this device and on your computer, signed in to the same account." }
        if isPrivateLAN(host) { return "This is a home-network address. It only works on the same Wi-Fi as your computer. Away from home? Use Tailscale." }
        if kind(of: host) == .publicAddress { return "Check the address and port, that the server is running, and that your provider's firewall allows SSH." }
        return "Check the address, that your computer is on and awake, and that Remote Login (SSH) is on."
    }
}


/// Finds a computer's Tailscale address over an SSH session v-Shell already has. Read-only.
public enum TailscaleLookup {
    /// Works on Linux (tailscale on PATH) and the Mac App Store / standalone app.
    public static let command = #"for t in tailscale /Applications/Tailscale.app/Contents/MacOS/Tailscale /usr/local/bin/tailscale /opt/homebrew/bin/tailscale; do if command -v "$t" >/dev/null 2>&1 || [ -x "$t" ]; then "$t" ip -4 2>/dev/null && exit 0; fi; done; exit 127"#

    /// First Tailscale IPv4 address in the output, or nil.
    public static func parse(_ output: String) -> String? {
        output.split(whereSeparator: { $0 == "\n" || $0 == " " || $0 == "\r" })
            .map { String($0).trimmingCharacters(in: .whitespaces) }
            .first { NetworkHint.isTailscale($0) && $0.split(separator: ".").count == 4 }
    }
}

/// Guesses from what a computer calls itself on the network.
public enum ComputerHint {
    /// "Ann's Mac mini" -> "ann". Macs name themselves after the account owner, and the
    /// first name is often the account short name. Only ever offered as a suggestion, never filled.
    public static func userSuggestion(fromComputerName name: String) -> String? {
        guard let r = name.range(of: #"^(.+?)['\u{2019}]s "#, options: .regularExpression) else { return nil }
        var owner = String(name[r]).dropLast(3)  // drop "'s "
        owner = owner.split(separator: " ").first ?? owner
        let u = owner.lowercased().filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." }
        return u.isEmpty ? nil : u
    }

    /// SF Symbol for a found computer, by its name.
    public static func symbol(forComputerName name: String) -> String {
        let n = name.lowercased()
        if n.contains("mac mini") { return "macmini" }
        if n.contains("macbook") || n.contains("laptop") { return "laptopcomputer" }
        if n.contains("imac") { return "desktopcomputer" }
        if n.contains("pi") || n.contains("raspberry") { return "cpu" }
        return "desktopcomputer"
    }
}

/// Why a session isn't connected, in words the banner can act on (F100 2026-11-15).
/// v-Shell never claims to know Tailscale's state: a Tailscale address that doesn't answer
/// while the internet works is phrased as a question.
public enum ConnectionProblem: Equatable, Sendable {
    case offline
    case tailscaleUnreachable
    case homeAsleep
    case homeOnCellular
    case signIn
    /// The computer answered with a different identity than the one saved (QA-02 2026-12-06).
    case identityChanged
    case other(String)

    public static func classify(isAuth: Bool, pathUp: Bool, onCellular: Bool, address: String, message: String) -> ConnectionProblem {
        if isAuth { return .signIn }
        if !pathUp { return .offline }
        if NetworkHint.isTailscale(address) { return .tailscaleUnreachable }
        if NetworkHint.isPrivateLAN(address) { return onCellular ? .homeOnCellular : .homeAsleep }
        return .other(message)
    }

    /// Network problems fix themselves when the network changes; sign-in problems don't.
    public var retriesOnNetworkChange: Bool { self != .signIn && self != .identityChanged }

    public func title(name: String) -> String {
        switch self {
        case .offline: return "No internet connection"
        case .tailscaleUnreachable: return "Can't reach \(name) through Tailscale"
        case .homeAsleep: return "\(name) isn't answering"
        case .homeOnCellular: return "\(name) only works on your home Wi-Fi"
        case .signIn: return "\(name) didn't accept the sign-in"
        case .identityChanged: return "\(name)'s identity changed"
        case .other: return "Can't reach \(name)"
        }
    }

    public var body: String {
        switch self {
        case .offline: return "v-Shell will reconnect when you're back online."
        case .tailscaleUnreachable: return "Is Tailscale on? Turn it on in the Tailscale app, then come back."
        case .homeAsleep: return "It may be asleep or off, or this isn't your home Wi-Fi. Wake it, then try again."
        case .homeOnCellular: return "You're on cellular. Join your home Wi-Fi, or set it up to work away from home."
        case .signIn: return "The password or key isn't allowed on this computer."
        case .identityChanged: return "v-Shell didn't connect. This happens when the computer was reinstalled, or when someone on this network is pretending to be it. If you didn't change the computer, don't continue."
        case .other: return "It didn't answer. Check that it's on, and if you use a VPN to reach it, that the VPN is on. Then try again."
        }
    }

    /// The raw error, shown small under the body (and sent to Get help), never as the body.
    public var detail: String? { if case .other(let m) = self, !m.isEmpty { return m }; return nil }

    public var symbol: String {
        switch self {
        case .offline: return "wifi.slash"
        case .tailscaleUnreachable: return "network.slash"
        case .homeAsleep: return "moon.zzz"
        case .homeOnCellular: return "antenna.radiowaves.left.and.right"
        case .signIn: return "lock.trianglebadge.exclamationmark"
        case .identityChanged: return "exclamationmark.shield"
        case .other: return "exclamationmark.circle"
        }
    }
}

/// A computer added by its address (often a pasted Tailscale 100.x) shows that address as its tab
/// name. Owner 2026-12-04: "make the name more standard ... a generic name and then allow users to
/// edit". After the first connect v-Shell asks the computer its own name, read-only; else "Computer".
public enum ComputerNaming {
    /// Mac: the name in Sharing settings. Linux and others: the short hostname. Prints, changes nothing.
    public static let command = "scutil --get ComputerName 2>/dev/null || hostname -s 2>/dev/null || hostname"
    public static let generic = "Computer"

    /// True when the name is still an address, i.e. the user never named it.
    public static func needsName(_ host: Host) -> Bool {
        let n = host.name.trimmingCharacters(in: .whitespaces).lowercased()
        return n.isEmpty || n == host.hostname.lowercased() || n == host.awayAddress?.lowercased() || looksLikeAddress(n)
    }

    static func looksLikeAddress(_ s: String) -> Bool {
        if s.hasSuffix(".ts.net") || s.contains(":") { return true }   // MagicDNS, IPv6 / fe80
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { Int($0).map { (0...255).contains($0) } ?? false }
    }

    /// First line of the reply, printable, at most 32 characters; nil when unusable.
    public static func parse(_ output: String) -> String? {
        guard let line = output.split(whereSeparator: \.isNewline).first else { return nil }
        let clean = String(String.UnicodeScalarView(line.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F && !(0x80...0x9F).contains($0.value) }))
            .trimmingCharacters(in: .whitespaces)
        guard !clean.isEmpty, !looksLikeAddress(clean.lowercased()), clean.lowercased() != "localhost" else { return nil }
        return String(clean.prefix(32))
    }

    /// "Computer", "Computer 2"... never the same as another saved computer's name.
    public static func unique(_ base: String, existing: [String]) -> String {
        let taken = Set(existing.map { $0.lowercased() })
        if !taken.contains(base.lowercased()) { return base }
        var i = 2
        while taken.contains("\(base) \(i)".lowercased()) { i += 1 }
        return "\(base) \(i)"
    }
}
