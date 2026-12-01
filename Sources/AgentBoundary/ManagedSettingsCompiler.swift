import Foundation

/// The subset of Claude Code's managed-settings.json this demo writes.
public struct ManagedSettings: Codable, Sendable, Equatable {
    public struct Permissions: Codable, Sendable, Equatable {
        public var deny: [String]
        public var ask: [String]
        public var allow: [String]
        public var defaultMode: String?
        public var disableAutoMode: String?
        public var disableBypassPermissionsMode: String?
        public var blockReadsOutsideWorkingDirectories: Bool?
    }

    public struct AutoMode: Codable, Sendable, Equatable {
        public var environment: [String]
        public var softDeny: [String]
        public var hardDeny: [String]

        enum CodingKeys: String, CodingKey {
            case environment
            case softDeny = "soft_deny"
            case hardDeny = "hard_deny"
        }
    }

    public var permissions: Permissions
    public var autoMode: AutoMode?
    public var allowManagedPermissionRulesOnly: Bool?
}

public enum ManagedSettingsCompiler {
    public static let defaultsToken = "$defaults"

    public static func compile(_ spec: BoundarySpec) -> ManagedSettings {
        let rules = spec.ruleSet
        var permissions = ManagedSettings.Permissions(
            deny: rules.deny.map(\.description),
            ask: rules.ask.map(\.description),
            allow: rules.allow.map(\.description),
            defaultMode: spec.startMode?.rawValue,
            disableAutoMode: nil,
            disableBypassPermissionsMode: spec.disableBypassPermissions ? "disable" : nil,
            blockReadsOutsideWorkingDirectories: spec.blockReadsOutsideWorkingDirectories ? true : nil
        )
        var autoMode: ManagedSettings.AutoMode?
        switch spec.autoMode {
        case .disabled:
            permissions.disableAutoMode = "disable"
        case let .allowed(environment, softDeny, hardDeny):
            autoMode = ManagedSettings.AutoMode(
                environment: withDefaults(environment),
                softDeny: withDefaults(softDeny),
                hardDeny: withDefaults(hardDeny)
            )
        }
        return ManagedSettings(
            permissions: permissions,
            autoMode: autoMode,
            allowManagedPermissionRulesOnly: spec.managedRulesOnly ? true : nil
        )
    }

    /// Pretty, key-sorted JSON ready for `/Library/Application Support/ClaudeCode/managed-settings.json`.
    public static func json(_ settings: ManagedSettings) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(settings)
        return String(decoding: data, as: UTF8.self)
    }

    static func withDefaults(_ entries: [String]) -> [String] {
        [defaultsToken] + entries.filter { $0 != defaultsToken }
    }
}
