import XCTest
@testable import VShellCore

/// "Delete all data" (2026-12-01): everything goes, a crash part-way is finished at the next
/// launch, and nothing writes itself back.
final class DataWipeTests: XCTestCase {
    private var root: URL!
    private var suite: String!
    private var defaults: UserDefaults!
    private var secrets: MemorySecretStore!
    private var cloud: MemoryCloud!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("wipe-\(UUID().uuidString)")
        suite = "vshell.wipe.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)
        secrets = MemorySecretStore()
        cloud = MemoryCloud()
        try fill()
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: root)
        defaults.removePersistentDomain(forName: suite)
    }

    private var support: URL { root.appendingPathComponent("Application Support") }
    private var caches: URL { root.appendingPathComponent("Caches") }
    private var snapshots: URL { root.appendingPathComponent("SplashBoard") }
    private var marker: URL { root.appendingPathComponent(".erasing") }

    /// One of everything the app stores.
    private func fill() throws {
        let backing = FileBacking(directory: support.appendingPathComponent("v-shell"))
        let store = HostStore(backing: backing)
        try store.add(Host(name: "Mac mini", hostname: "mac-mini.local", user: "sam"), entitlements: .pro)
        store.upsertSnippet(Snippet(title: "Status", command: "git status"))
        HostKeyTrust(backing: backing).trust(host: "mac-mini.local", port: 22, fingerprint: "SHA256:x")
        for d in [caches, snapshots] {
            try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
            try Data("x".utf8).write(to: d.appendingPathComponent("file"))
        }
        CommandHistory(defaults: defaults).record("ls", host: store.hosts[0].id)
        SupportLog(defaults: defaults).add("session open")
        defaults.set(true, forKey: "appLock")
        try KeyManager(store: secrets).ensureKey()
        try secrets.set(Data("k".utf8), for: "imported-1")
        cloud.items = ["hosts": store.exportJSON(), "snippets": store.exportSnippetsJSON()]
    }

    private func wipe() -> DataWipe {
        DataWipe(marker: marker, directories: [support, caches], bestEffort: [snapshots],
                 defaults: defaults, defaultsDomain: suite, secrets: secrets, cloud: cloud)
    }

    private func files(_ dir: URL) -> [String] { (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? [] }

    private func assertNothingLeft(file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(files(support), [], file: file, line: line)
        XCTAssertEqual(files(caches), [], file: file, line: line)
        XCTAssertFalse(FileManager.default.fileExists(atPath: snapshots.path), file: file, line: line)
        XCTAssertTrue(secrets.allIDs.isEmpty, file: file, line: line)
        XCTAssertTrue(cloud.items.isEmpty, file: file, line: line)
        XCTAssertTrue((defaults.persistentDomain(forName: suite) ?? [:]).isEmpty, file: file, line: line)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path), file: file, line: line)
        // What a fresh launch would read:
        let store = HostStore(backing: FileBacking(directory: support.appendingPathComponent("v-shell")))
        XCTAssertTrue(store.hosts.isEmpty && store.snippets.isEmpty && store.metrics.isEmpty, file: file, line: line)
        XCTAssertFalse(KeyManager(store: secrets).hasKey(), file: file, line: line)
        XCTAssertEqual(SupportLog(defaults: defaults).recent, [], file: file, line: line)
    }

    func testWipeErasesEverything() {
        XCTAssertFalse(files(support).isEmpty)
        XCTAssertEqual(secrets.allIDs.count, 2)
        let report = wipe().run()
        XCTAssertTrue(report.clean, "\(report.leftovers)")
        assertNothingLeft()
    }

    func testNothingHappensWithoutAnInterruptedWipe() {
        XCTAssertFalse(wipe().resumeIfInterrupted())
        XCTAssertEqual(secrets.allIDs.count, 2)
        XCTAssertFalse(files(support).isEmpty)
    }

    /// A crash or a kill after any step leaves the marker, and the next launch finishes the job.
    func testCrashAfterAnyStepIsFinishedAtNextLaunch() throws {
        struct Crash: Error {}
        for step in ["marker", "secrets", "cloud", "files", "defaults"] {
            try? FileManager.default.removeItem(at: root)
            defaults.removePersistentDomain(forName: suite)
            secrets = MemorySecretStore(); cloud = MemoryCloud()
            try fill()
            let w = wipe()
            w.afterStep = { if $0 == step { throw Crash() } }
            XCTAssertFalse(w.run().clean, step)
            XCTAssertTrue(wipe().interrupted, "marker must survive a stop after \(step)")
            XCTAssertTrue(wipe().resumeIfInterrupted(), step)
            assertNothingLeft()
        }
    }

    /// The key goes first: a stop right after that step leaves no key, whatever else is left.
    func testKeysAreErasedBeforeAnythingElse() {
        struct Crash: Error {}
        let w = wipe()
        w.afterStep = { if $0 == "secrets" { throw Crash() } }
        w.run()
        XCTAssertTrue(secrets.allIDs.isEmpty)
        XCTAssertFalse(files(support).isEmpty, "files come later")
    }

    /// Something that can never be removed is reported, retried once at launch, and then left:
    /// it must not erase new data at every launch.
    func testLeftoverIsReportedAndRetriedOnce() {
        final class Stuck: SecretStore {
            func get(_ id: String) -> Data? { Data() }
            func set(_ data: Data, for id: String) throws {}
            func delete(_ id: String) {}
            func deleteAll() {}
            var allIDs: [String] { ["device"] }
        }
        let w = DataWipe(marker: marker, directories: [support], defaults: defaults, defaultsDomain: suite, secrets: Stuck(), cloud: nil)
        let report = w.run()
        XCTAssertEqual(report.leftovers, ["keychain: 1 item(s)"])
        XCTAssertTrue(w.interrupted)
        XCTAssertTrue(w.resumeIfInterrupted())
        XCTAssertFalse(w.interrupted)
        XCTAssertFalse(w.resumeIfInterrupted())
    }

    /// The old stores still hold everything in memory; once sealed they cannot write it back.
    func testSealedBackingDoesNotWriteBack() throws {
        let backing = FileBacking(directory: support.appendingPathComponent("v-shell"))
        let store = HostStore(backing: backing)
        backing.seal()
        wipe().run()
        store.upsertSnippet(Snippet(title: "late", command: "late"))
        try? store.add(Host(hostname: "late.local", user: "sam"), entitlements: .pro)
        assertNothingLeft()
    }

    func testSupportLogDropsLateLinesUntilResumed() {
        let log = SupportLog(defaults: defaults)
        log.add("one")
        log.eraseAndPause()
        log.add("late line from a closing session")
        XCTAssertEqual(log.recent, [])
        XCTAssertNil(defaults.stringArray(forKey: "supportLog.v1"))
        log.resume()
        log.add("fresh")
        XCTAssertEqual(log.recent.count, 1)
    }

    /// The real Keychain (macOS login keychain here, the app's own group on iOS): every item of the
    /// service goes, other services stay.
    func testKeychainDeleteAllRemovesEveryItemOfTheService() throws {
        let mine = KeychainSecretStore(service: "app.vshell.test.\(UUID().uuidString)")
        let other = KeychainSecretStore(service: "app.vshell.test.other.\(UUID().uuidString)")
        do { try mine.set(Data("a".utf8), for: "device") } catch { throw XCTSkip("no Keychain in this environment: \(error)") }
        try mine.set(Data("b".utf8), for: "imported-1")
        try other.set(Data("c".utf8), for: "device")
        defer { other.deleteAll() }
        XCTAssertEqual(Set(mine.allIDs), ["device", "imported-1"])
        mine.deleteAll()
        XCTAssertEqual(mine.allIDs, [])
        XCTAssertNil(mine.get("device"))
        XCTAssertNil(mine.get("imported-1"))
        XCTAssertEqual(other.get("device"), Data("c".utf8))
    }

    /// The command shown before and after the erase removes exactly this key's line.
    func testRemovalCommandRemovesOnlyThisKey() throws {
        let km = KeyManager(store: MemorySecretStore())
        try km.ensureKey()
        let mine = try XCTUnwrap(km.publicKeyLine(comment: "v-shell@iPhone"))
        let other = KeyManager.openSSHPublicKey(Curve25519Key.new(), comment: "laptop")
        let command = try XCTUnwrap(KeyManager.removalCommand(forOpenSSHLine: mine))
        XCTAssertTrue(command.hasPrefix("sed -i.bak '\\|AAAA"))
        XCTAssertFalse(command.contains("v-shell@iPhone"), "matches the key, not the comment")

        let dir = root.appendingPathComponent("home/.ssh")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appendingPathComponent("authorized_keys")
        try "\(other)\nno-pty \(mine)\n\(mine)\n".write(to: file, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", command]
        p.environment = ["HOME": root.appendingPathComponent("home").path, "PATH": "/usr/bin:/bin"]
        try p.run(); p.waitUntilExit()
        XCTAssertEqual(p.terminationStatus, 0)
        XCTAssertEqual(try String(contentsOf: file, encoding: .utf8), "\(other)\n")
        XCTAssertEqual(files(dir), ["authorized_keys"])

        // Anything that is not a plain key line gets no command (nothing odd can reach a shell).
        XCTAssertNil(KeyManager.removalCommand(forOpenSSHLine: "ssh-ed25519 AAAA'$(touch /tmp/x)' c"))
        XCTAssertNil(KeyManager.removalCommand(forOpenSSHLine: "garbage"))
    }
}

import CryptoKit
private enum Curve25519Key { static func new() -> Curve25519.Signing.PublicKey { Curve25519.Signing.PrivateKey().publicKey } }
