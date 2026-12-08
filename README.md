<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/v-shell-logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="img/v-shell-logo-light.png">
    <img src="img/v-shell-logo-light.png" width="340" alt="&gt;_ v-Shell">
  </picture>
</p>

# v-Shell security core

The code in [v-Shell](https://v-shell.cerebro.host) that decides whom to trust: the SSH client, host-key checks, keys, pairing, sync sanitising and data deletion. v-Shell is an SSH terminal for iPhone and iPad. This copy matches App Store build **202612080800** (tag `build-202612080800`).

[Website](https://v-shell.cerebro.host) | [Security page](https://v-shell.cerebro.host/security) | [Report a problem](SECURITY.md) | [Privacy](https://v-shell.cerebro.host/privacy)

> [!IMPORTANT]
> Source-available, not open source. You may read, run and test this code and do security research on it. You may not redistribute it or ship it in a product. See [License](#license).

## Claims and where to check them
Each claim points to the file that makes it true and the tests that check it. "No test yet" means the code is there and a test is not.

| Claim | Code | Tests |
|---|---|---|
| Nothing is sent before the computer's identity is checked. First use asks, except a pairing link with this attempt's code whose fingerprint matches (see below). | [SSHConnection.swift](Packages/VShellCore/Sources/VShellSSH/SSHConnection.swift), [Policies.swift](Packages/VShellCore/Sources/VShellCore/Policies.swift) | `testFirstUseIsNeverSilent` (live), `testHostKeyTrust` |
| A changed host key stops the connection. It is never learned. | same | `testHostKeyTrust`, `testKeySetupThenShellAndTOFU` (live) |
| A second address (for example Tailscale) accepts the key already known for that computer and no other. | [SSHConnection.swift](Packages/VShellCore/Sources/VShellSSH/SSHConnection.swift) | No test yet |
| Channels the server opens (forwarding, X11, agent) are refused. | [SSHConnection.swift](Packages/VShellCore/Sources/VShellSSH/SSHConnection.swift) | No test yet |
| Command output is capped at 256 KB. Commands have a time limit. | [SSHConnection.swift](Packages/VShellCore/Sources/VShellSSH/SSHConnection.swift) | No test yet |
| Keys are Ed25519, made on the device and kept in the Keychain for this device after first unlock. | [KeyManager.swift](Packages/VShellCore/Sources/VShellCore/KeyManager.swift) | `testKeyGenerationIsStableAndFormatted`, `testKnownVectorFingerprint` |
| Key import takes Ed25519 and ECDSA. Everything else is refused. | [KeyImport.swift](Packages/VShellCore/Sources/VShellCore/KeyImport.swift) | `testKeyImportECDSAAndRejections`, `testImportedECDSAKeyLogsIn` (live) |
| Values v-Shell puts into commands on your computer are single-quoted or limited to letters, digits, `-` and `_`. | [ShellQuote.swift](Packages/VShellCore/Sources/VShellCore/ShellQuote.swift) | `testQuote`, `testInstallCommandRunsInRealShellAndIsIdempotent`, `testTmuxSanitize` |
| Metric commands must be read-only. | [Metrics.swift](Packages/VShellCore/Sources/VShellCore/Metrics.swift) | `testSafety`, `testDangerousRejected` |
| Links, QR codes and `~/.ssh/config` are parsed into a computer and nothing runs. | [Importers.swift](Packages/VShellCore/Sources/VShellCore/Importers.swift) | `testLinks`, `testSSHConfig`, `testFingerprintInSetupLink` |
| iCloud sync drops startup commands and hidden keypresses. | [Storage.swift](Packages/VShellCore/Sources/VShellCore/Storage.swift) | `testMergeStripsRunnableContent`, `testMergeStripsHiddenKeypresses` |
| The support log masks addresses, user names and host names as it is written. | [Support.swift](Packages/VShellCore/Sources/VShellCore/Support.swift) | `testRedactMasksHostNamesIPv6UsersAndPaths`, `testReportHasNoAddresses` |
| Delete all data erases keys first, then every store, and finishes after a crash. | [DataWipe.swift](Packages/VShellCore/Sources/VShellCore/DataWipe.swift) | `testKeysAreErasedBeforeAnythingElse`, `testCrashAfterAnyStepIsFinishedAtNextLaunch` |
| The pairing line accepts a v-Shell public key and nothing else. | [PairingLine.swift](Packages/VShellCore/Sources/VShellCore/PairingLine.swift) | `testRefusesAnythingButAKey`, `testOneLineQuotedOnce`, `testRunsInAShell` |
| A pairing link needs the one-time code this phone put in the line. Each Copy line makes a new code. It works once, for 10 minutes. | [PairingLine.swift](Packages/VShellCore/Sources/VShellCore/PairingLine.swift) | `testLinkNeedsThisTrysCode` |
| The session check before re-attaching a tab changes nothing on the computer. | [SessionProbe.swift](Packages/VShellCore/Sources/VShellCore/SessionProbe.swift) | `testCommandIsSafeAndExact`, `testParseMacAndLinux` |
| Dictation sends the changed text. Typing, control keys and escape sequences pass through unchanged. | [TypingDiff.swift](Packages/VShellCore/Sources/VShellCore/TypingDiff.swift) | `testTypingUnchanged`, `testDictationSendsOnlyTheChange`, `testControlKeysEndTheRun` |
| `server/setup.sh` is the script on the website. | [setup.sh.sha256](server/setup.sh.sha256) | Compare with the hash on the security page |

## Pair your Mac without a password
v-Shell builds one line on the phone. You paste it into Terminal on your Mac. The line:

1. Adds this phone's public key to `~/.ssh/authorized_keys` if it is not there. The key must match a strict pattern before it goes into the line. It is passed as `$1`, so the script has no quoting to get wrong.
2. Checks that Remote Login is on. If it is off, it opens System Settings and stops.
3. Reads the computer's host-key fingerprint from `/etc/ssh/ssh_host_ed25519_key.pub`.
4. Notes whether `claude`, `codex` and `tmux` are installed.
5. Puts a `vshell://add` link on the clipboard, or prints it on a computer without `pbcopy`. The link holds the address, user name, computer name, fingerprint, that tool list and an 8-character one-time code.

v-Shell accepts the link if it carries the code this phone put in the line, within 10 minutes of the last Copy line or Send to my Mac. Each Copy line makes a new code, and a code works once. When the fingerprint the computer shows matches the one in that link, v-Shell trusts it without asking "Is this your computer?" A web page that writes to your clipboard cannot know the code, so it cannot plant a fake computer.

The line uses no sudo and downloads nothing. The one connection it opens is a check of port 22 on the Mac itself (127.0.0.1). Your computer's password never reaches the phone.

## What is here
- `Packages/VShellCore/Sources/VShellSSH`: the SSH client.
- `Packages/VShellCore/Sources/VShellCore`: keys, key import, link, QR and `~/.ssh/config` parsing, pairing, the session check, iCloud sync sanitising, remote commands, metric command safety, support log redaction and Delete all data.
- `Packages/swift-nio-ssh`: Apple's swift-nio-ssh 0.15.0 (Apache 2.0) with one patch for keyboard-interactive sign-in, listed in `VSHELL-PATCHES.md`. Its dependencies are pinned to exact versions.
- `server/setup.sh`: the optional setup script from the website, with its SHA256.
- Tests, including live tests against OpenSSH in Docker.

## What is not here
The app's screens (SwiftUI) are not published. These protections live there and are described on the [security page](https://v-shell.cerebro.host/security):
- The "Is this your computer?" prompt. When a pairing link with this attempt's code arrives and the fingerprint the computer shows matches the one in the link, the app trusts it without the prompt. A fingerprint from any other link or QR code can stop a connection and cannot approve one.
- The Face ID lock.
- Secure typing at password prompts.
- How links, QR codes and the clipboard are shown before anything connects.

## Run the tests
Needs a Mac with Xcode. The live tests need Docker.
```
scripts/test-sshd.sh
VSHELL_SSHD=1 swift test --package-path Packages/VShellCore
```
Without Docker, `swift test --package-path Packages/VShellCore` runs everything except the live SSH tests.

## Limits
- Nobody can prove the App Store app was built from this code. iOS builds are not reproducible. Each release here carries the App Store build number it matches.
- This code has had AI-assisted security reviews and automated tests. It has not had a paid third-party penetration test.
- Some trust decisions are in the app screens and are not published (see above).

## Report a problem
Email **support@cerebro.host** with "Security" in the subject, or use Report a vulnerability on this repository's Security tab. We reply within 2 business days. Safe harbor and the research permission are in [SECURITY.md](SECURITY.md). There is no paid bug bounty. We credit reporters who want credit.

## Your data
- v-Shell has no account and collects no data. [Privacy policy](https://v-shell.cerebro.host/privacy)
- Settings > Delete all data erases your computers, commands, history, settings, keys and the iCloud copy.
- To have email you sent us deleted, write to support@cerebro.host with the subject "Delete my data". [What stays after you delete the app](https://v-shell.cerebro.host/privacy#delete)

## License
- Our code: [PolyForm Strict 1.0.0](LICENSE.md), plus the security research permission in [SECURITY.md](SECURITY.md).
- `Packages/swift-nio-ssh`: Apache 2.0 (its own `LICENSE.txt`), including our patch.
- Required Notice: Copyright 2026 Cerebro AI (https://v-shell.cerebro.host). v-Shell is a trademark of Cerebro AI.
