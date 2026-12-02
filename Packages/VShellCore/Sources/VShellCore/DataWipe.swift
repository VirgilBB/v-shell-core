import Foundation

/// iCloud key-value storage as the wipe sees it. The app passes NSUbiquitousKeyValueStore.
public protocol CloudKeyValue: AnyObject {
    var storedKeys: [String] { get }
    func remove(_ key: String)
    func flush()
}

public final class MemoryCloud: CloudKeyValue {
    public var items: [String: Data] = [:]
    public init() {}
    public var storedKeys: [String] { Array(items.keys) }
    public func remove(_ key: String) { items[key] = nil }
    public func flush() {}
}

/// "Delete all data": erases everything the app stored and reports what, if anything, is left.
///
/// Order: marker file, keys, iCloud copy, files, preferences, marker. The marker is written before
/// anything is erased and removed last, so a crash or a kill part-way leaves the marker behind and
/// the next launch finishes the job (`resumeIfInterrupted`) before any data is read. Every step is
/// safe to repeat.
public final class DataWipe {
    public struct Report: Equatable, Sendable {
        public var leftovers: [String] = []
        public var clean: Bool { leftovers.isEmpty }
    }

    let marker: URL
    let directories: [URL]
    let bestEffort: [URL]
    let defaults: UserDefaults
    let defaultsDomain: String
    let secrets: SecretStore
    let cloud: CloudKeyValue?
    /// Test hook: called after each step with its name. Throwing stops the wipe there, the way a
    /// crash would.
    var afterStep: ((String) throws -> Void)?

    /// - Parameters:
    ///   - marker: a file outside `directories`.
    ///   - directories: emptied, not removed (iOS owns the folders themselves), then checked.
    ///   - bestEffort: removed whole and not checked (folders iOS may write again at any time,
    ///     such as app-switcher snapshots).
    public init(marker: URL, directories: [URL], bestEffort: [URL] = [], defaults: UserDefaults, defaultsDomain: String,
                secrets: SecretStore, cloud: CloudKeyValue?) {
        self.marker = marker; self.directories = directories; self.bestEffort = bestEffort; self.defaults = defaults
        self.defaultsDomain = defaultsDomain; self.secrets = secrets; self.cloud = cloud
    }

    public var interrupted: Bool { FileManager.default.fileExists(atPath: marker.path) }

    /// Finishes a wipe that did not reach its end. Returns true when it had to.
    @discardableResult
    public func resumeIfInterrupted() -> Bool {
        guard interrupted else { return false }
        run()
        // One retry only: a file that can never be removed must not wipe new data at every launch.
        try? FileManager.default.removeItem(at: marker)
        return true
    }

    @discardableResult
    public func run() -> Report {
        do { return try runSteps() } catch { return Report(leftovers: ["stopped: \(error)"]) }
    }

    func runSteps() throws -> Report {
        let fm = FileManager.default
        try? fm.createDirectory(at: marker.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? Data("erasing".utf8).write(to: marker, options: .atomic)
        try afterStep?("marker")

        secrets.deleteAll()
        try afterStep?("secrets")

        if let cloud {
            for k in cloud.storedKeys { cloud.remove(k) }
            cloud.flush()
        }
        try afterStep?("cloud")

        for dir in directories {
            for item in (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
            where item.standardizedFileURL != marker.standardizedFileURL {
                try? fm.removeItem(at: item)
            }
        }
        for item in bestEffort { try? fm.removeItem(at: item) }
        try afterStep?("files")

        defaults.removePersistentDomain(forName: defaultsDomain)
        for k in defaults.persistentDomain(forName: defaultsDomain)?.keys.map({ $0 }) ?? [] { defaults.removeObject(forKey: k) }
        defaults.synchronize()
        try afterStep?("defaults")

        let report = verify()
        // Leftovers keep the marker, so the next launch tries again.
        if report.clean { try? fm.removeItem(at: marker) }
        return report
    }

    /// Looks at the real stores again instead of trusting the calls above.
    public func verify() -> Report {
        let fm = FileManager.default
        var r = Report()
        if !secrets.allIDs.isEmpty { r.leftovers.append("keychain: \(secrets.allIDs.count) item(s)") }
        if let cloud, !cloud.storedKeys.isEmpty { r.leftovers.append("icloud: \(cloud.storedKeys.count) key(s)") }
        for dir in directories {
            let left = ((try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
                .filter { $0.standardizedFileURL != marker.standardizedFileURL }
            if !left.isEmpty { r.leftovers.append("files: \(left.count) in \(dir.lastPathComponent)") }
        }
        if let d = defaults.persistentDomain(forName: defaultsDomain), !d.isEmpty { r.leftovers.append("settings: \(d.count) value(s)") }
        return r
    }
}
