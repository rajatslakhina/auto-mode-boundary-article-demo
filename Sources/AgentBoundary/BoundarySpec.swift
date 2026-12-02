import Foundation

/// Something on an iOS engineer's machine an agent should never read or write.
public struct ProtectedAsset: Sendable, Equatable, Identifiable {
    public let name: String
    public let why: String
    /// Path patterns in Claude Code rule syntax. Each becomes a Read and an Edit deny rule.
    public let patterns: [String]

    public var id: String { name }

    public init(name: String, why: String, patterns: [String]) {
        self.name = name
        self.why = why
        self.patterns = patterns
    }
}

/// What the lead decides about auto mode for the whole team.
public enum AutoModePolicy: Sendable, Equatable {
    /// `permissions.disableAutoMode: "disable"`: nobody can select auto mode.
    case disabled
    /// Auto mode stays available; the classifier gets the team's prose rules.
    /// Every list is emitted with `"$defaults"` first so built-in rules survive.
    case allowed(environment: [String], softDeny: [String], hardDeny: [String])
}

/// Claude Code's permission modes, as config values (`default` is the mode labelled Manual).
public enum PermissionMode: String, Sendable, CaseIterable, Codable {
    case manual = "default"
    case acceptEdits, plan, auto, dontAsk, bypassPermissions
}

/// The team's agent boundary, written once and compiled into managed settings.
public struct BoundarySpec: Sendable, Equatable {
    public var assets: [ProtectedAsset]
    public var deniedCommands: [String]
    public var askCommands: [String]
    public var allowedCommands: [String]
    public var autoMode: AutoModePolicy
    /// `permissions.defaultMode`. `nil` leaves the built-in default in charge, which for
    /// interactive terminal and VS Code sessions is auto mode (v2.1.283+) on supported models;
    /// on Bedrock, Agent Platform and Foundry that means Sonnet 5+, Opus 4.7+, Haiku 5.5, Fable.
    public var startMode: PermissionMode?
    public var disableBypassPermissions: Bool
    /// `permissions.blockReadsOutsideWorkingDirectories`: the file tools refuse reads outside
    /// the working directories in every mode. Off in the preset because iOS work often reads
    /// DerivedData logs and simulator files under ~/Library; turn it on where you can.
    public var blockReadsOutsideWorkingDirectories: Bool
    /// `allowManagedPermissionRulesOnly`: managed settings become the only source of permission
    /// rules. Without it, an allow rule in user or project settings, or one saved by a
    /// "don't ask again" click, resolves before the classifier ever sees the action.
    public var managedRulesOnly: Bool
    /// Commands run as `PreToolUse` hooks on every Bash call (`hooks.PreToolUse` with matcher
    /// `Bash`). Against the rules a hook can only add strictness: its "allow" doesn't skip a deny or ask
    /// rule, and across hooks the precedence is deny > defer > ask > allow. Managed hooks
    /// can't be removed by user or project settings.
    public var bashHookCommands: [String]
    /// Sets `"onFailure": "block"` on those hooks: if a hook can't start, crashes or times out,
    /// the Bash call is blocked instead of continuing. Off in the preset, because a Mac without
    /// python3 or the script would then block every Bash call.
    public var bashHooksBlockOnFailure: Bool
    /// `allowManagedHooksOnly`: block user, project, local and plugin hooks. Off in the preset;
    /// the managed hook already runs alongside them and can't be overridden by their "allow".
    public var managedHooksOnly: Bool

    public init(
        assets: [ProtectedAsset],
        deniedCommands: [String] = [],
        askCommands: [String] = [],
        allowedCommands: [String] = [],
        autoMode: AutoModePolicy,
        startMode: PermissionMode? = nil,
        disableBypassPermissions: Bool = true,
        blockReadsOutsideWorkingDirectories: Bool = false,
        managedRulesOnly: Bool = false,
        bashHookCommands: [String] = [],
        bashHooksBlockOnFailure: Bool = false,
        managedHooksOnly: Bool = false
    ) {
        self.assets = assets
        self.deniedCommands = deniedCommands
        self.askCommands = askCommands
        self.allowedCommands = allowedCommands
        self.autoMode = autoMode
        self.startMode = startMode
        self.disableBypassPermissions = disableBypassPermissions
        self.blockReadsOutsideWorkingDirectories = blockReadsOutsideWorkingDirectories
        self.managedRulesOnly = managedRulesOnly
        self.bashHookCommands = bashHookCommands
        self.bashHooksBlockOnFailure = bashHooksBlockOnFailure
        self.managedHooksOnly = managedHooksOnly
    }

    public var ruleSet: RuleSet {
        let pathRules = assets.flatMap(\.patterns).flatMap { pattern in
            [PermissionRule(tool: .read, specifier: pattern), PermissionRule(tool: .edit, specifier: pattern)]
        }
        return RuleSet(
            deny: pathRules + deniedCommands.map { PermissionRule(tool: .bash, specifier: $0) },
            ask: askCommands.map { PermissionRule(tool: .bash, specifier: $0) },
            allow: allowedCommands.map { PermissionRule(tool: .bash, specifier: $0) }
        )
    }
}
