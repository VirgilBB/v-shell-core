import Foundation

public enum ShellQuote {
    /// POSIX single-quote escaping: abc'd -> 'abc'\''d'
    public static func quote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
    /// Text typed into the terminal WITHOUT pressing Return: control characters (CR, LF, Ctrl-keys,
    /// ESC, DEL) are keypresses at a shell, so they are removed. A snippet that says "never presses
    /// Return" must not carry its own.
    public static func typeOnly(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F && !(0x80...0x9F).contains($0.value) }))
    }
}

/// Builds the remote commands the app runs. Kept pure so they are unit tested.
public enum RemoteCommands {
    /// Idempotently adds a public key line to ~/.ssh/authorized_keys with correct perms.
    /// Prints VSHELL_KEY_OK on success so the app can verify.
    public static func installAuthorizedKey(_ publicKeyLine: String) -> String {
        let k = ShellQuote.quote(publicKeyLine.trimmingCharacters(in: .whitespacesAndNewlines))
        return "umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
            + "chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && "
            + "(grep -qxF \(k) ~/.ssh/authorized_keys || printf '%s\\n' \(k) >> ~/.ssh/authorized_keys) && "
            + "echo VSHELL_KEY_OK"
    }

    /// tmux session names: letters, digits, - and _ only.
    public static func sanitizeSessionName(_ name: String) -> String {
        let allowed = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
        let s = String(name.filter { allowed.contains($0) })
        return s.isEmpty ? "vshell" : String(s.prefix(32))
    }

    /// Attach-or-create tmux; if tmux is missing, a normal login shell.
    /// Sent as the exec command so a reconnect lands back in the same session.
    /// Homebrew paths are added because macOS non-interactive exec has a minimal PATH.
    /// Attach or create. With `plain` (default) the session hides tmux's status line, even when the
    /// user has their own tmux config (a desktop status bar sat above the phone keyboard, owner
    /// 2026-12-03). Mouse is turned on only when there is no user config, so their own choice holds.
    /// Session-scoped options only: the user's files and global tmux settings are never touched.
    /// `startup` (e.g. `cd ~/code/app && claude`) runs only when the session is CREATED: with -A
    /// tmux ignores the command when the session already exists, so a reconnect never types it into
    /// a running agent. A shell follows it so the session survives the program exiting.
    public static func tmuxAttach(session: String, plain: Bool = true, startup: String = "") -> String {
        let s = sanitizeSessionName(session)
        let first = startup.trimmingCharacters(in: .whitespacesAndNewlines)
        let attach = first.isEmpty ? "tmux new-session -A -s \(s)"
            : "tmux new-session -A -s \(s) " + ShellQuote.quote(first + "; exec \"${SHELL:-/bin/sh}\" -l")
        // Always keep v-Shell's session alive while the phone is away: a user config with
        // `destroy-unattached on` killed it the moment iOS closed the app (owner's MacBook, 2026-12-03).
        let keep = " \\; set-option destroy-unattached off"
        // The yellow [12/345] box tmux shows top-right while scrolling back (owner 2026-12-04: "I don't
        // think we need that"). -q: tmux before 3.4 has no such option and must not abort the chain.
        // tmux 3.5a and older (Ubuntu 24.04 ships 3.4) have no such option: there the box takes the
        // terminal's own colours instead of yellow (G0 row 26). versionCheck puts that extra tmux
        // command in "$@" (not ${x:+...}) so it splits the same in sh, bash and zsh.
        let hidePos = " \\; set-option -q copy-mode-position-format '' \"$@\""
        let versionCheck = "set --; case \"$(tmux -V 2>/dev/null)\" in 'tmux 1.'*|'tmux 2.'*|'tmux 3.'[0-5]*) set -- \\; set-option mode-style bg=default,fg=default;; esac; "
        let start = plain
            ? versionCheck + "if [ -f ~/.tmux.conf ] || [ -f \"${XDG_CONFIG_HOME:-$HOME/.config}/tmux/tmux.conf\" ]; then exec \(attach)\(keep) \\; set-option status off\(hidePos); "
              + "else exec \(attach)\(keep) \\; set-option status off\(hidePos) \\; set-option mouse on; fi"
            : "exec \(attach)\(keep) \\; set-option -u status \\; set-option -qu copy-mode-position-format"   // undo our hides; their config takes over
        return "PATH=\"$PATH:/opt/homebrew/bin:/usr/local/bin\"; "
            + "if command -v tmux >/dev/null 2>&1; then \(start); "
            + "else echo 'v-Shell: tmux not found, opening a normal shell (sessions will not survive disconnects).'; "
            + "exec \"${SHELL:-/bin/sh}\" -l; fi"
    }
}
