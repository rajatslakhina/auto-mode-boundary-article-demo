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

    /// One `PreToolUse` command hook, run for every Bash call.
    public struct CommandHook: Codable, Sendable, Equatable {
        public var type: String
        public var command: String
        /// `"block"` stops the call when the hook can't start, crashes or times out
        /// (Claude Code v2.1.295+). Omitted, Claude Code carries on with the call.
        public var onFailure: String?
    }

    public struct HookGroup: Codable, Sendable, Equatable {
        public var matcher: String
        public var hooks: [CommandHook]
    }

    public struct Hooks: Codable, Sendable, Equatable {
        public var preToolUse: [HookGroup]

        enum CodingKeys: String, CodingKey {
            case preToolUse = "PreToolUse"
        }
    }

    public var permissions: Permissions
    public var autoMode: AutoMode?
    public var allowManagedPermissionRulesOnly: Bool?
    public var hooks: Hooks?
    public var allowManagedHooksOnly: Bool?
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
        let hooks: ManagedSettings.Hooks? = spec.bashHookCommands.isEmpty ? nil : ManagedSettings.Hooks(
            preToolUse: [ManagedSettings.HookGroup(
                matcher: "Bash",
                hooks: spec.bashHookCommands.map {
                    ManagedSettings.CommandHook(
                        type: "command", command: $0, onFailure: spec.bashHooksBlockOnFailure ? "block" : nil)
                }
            )]
        )
        return ManagedSettings(
            permissions: permissions,
            autoMode: autoMode,
            allowManagedPermissionRulesOnly: spec.managedRulesOnly ? true : nil,
            hooks: hooks,
            allowManagedHooksOnly: spec.managedHooksOnly ? true : nil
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
