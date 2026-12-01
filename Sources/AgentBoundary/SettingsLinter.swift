import Foundation

public enum SettingsScope: String, Sendable, CaseIterable {
    case managed, user, project, projectLocal

    var isProject: Bool { self == .project || self == .projectLocal }
}

public struct LintFinding: Sendable, Equatable, Identifiable {
    public enum Severity: Int, Sendable, Comparable {
        case info, warning, error
        public static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }
    }

    public enum Kind: String, Sendable {
        case invalidJSON
        case unparseableRule
        case wrongType
        case singleSlashLooksAbsolute
        case startModeIgnoredInProject
        case autoModeIgnoredInProject
        case missingDefaults
        case readDeniedEditNot
        case midPatternWildcard
        case bypassNotDisabled
        case autoStartsByDefault
    }

    public let kind: Kind
    public let severity: Severity
    public let subject: String
    public let message: String

    public var id: String { kind.rawValue + "|" + subject }
}

/// Catches settings that look like a boundary but don't hold, based on behaviour the
/// Claude Code docs describe. `error`: the setting doesn't do what its author meant.
/// `warning`: a gap worth closing. `info`: a default you should choose on purpose.
public enum SettingsLinter {
    static let systemRoots: Set<String> = ["Users", "Library", "System", "Applications", "private", "etc", "var", "tmp", "opt", "Volumes", "home"]

    public static func lint(json: Data, scope: SettingsScope) -> [LintFinding] {
        guard let root = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] else {
            return [LintFinding(kind: .invalidJSON, severity: .error, subject: "settings", message: "Not a JSON object, so Claude Code can't use any of it.")]
        }
        var findings: [LintFinding] = []
        let permissions: [String: Any]
        if let value = root["permissions"], !(value is [String: Any]) {
            findings.append(LintFinding(kind: .wrongType, severity: .error, subject: "permissions", message: "permissions must be an object; Claude Code can't read rules from this."))
            permissions = [:]
        } else {
            permissions = root["permissions"] as? [String: Any] ?? [:]
        }
        var rules: [(list: String, raw: String)] = []
        for list in ["deny", "ask", "allow"] {
            guard let value = permissions[list] else { continue }
            guard let entries = value as? [Any] else {
                findings.append(LintFinding(kind: .wrongType, severity: .error, subject: "permissions.\(list)", message: "\(list) must be an array of rule strings."))
                continue
            }
            for entry in entries {
                if let raw = entry as? String {
                    rules.append((list, raw))
                } else {
                    findings.append(LintFinding(kind: .wrongType, severity: .error, subject: "permissions.\(list)", message: "Every entry in \(list) must be a rule string."))
                }
            }
        }

        for (list, raw) in rules {
            guard let rule = PermissionRule(parsing: raw) else {
                if ["Read(", "Edit(", "Bash("].contains(where: raw.hasPrefix) {
                    findings.append(LintFinding(kind: .unparseableRule, severity: .error, subject: raw, message: "Malformed rule in \(list); it won't match what you expect."))
                }
                continue
            }
            guard let spec = rule.specifier else { continue }
            switch rule.tool {
            case .read, .edit:
                if spec.hasPrefix("/"), !spec.hasPrefix("//"),
                   let first = spec.split(separator: "/").first, systemRoots.contains(String(first)) {
                    findings.append(LintFinding(kind: .singleSlashLooksAbsolute, severity: .error, subject: raw, message: "A single leading / anchors at the settings source, not the filesystem root. Use /\(spec)."))
                }
                let editCovered = rules.contains { $0.list == "deny" && ($0.raw == "Edit(\(spec))" || $0.raw == "Edit") }
                if rule.tool == .read, list == "deny", !editCovered {
                    findings.append(LintFinding(kind: .readDeniedEditNot, severity: .warning, subject: raw, message: "A Read deny already blocks the Edit and Write tools, but not NotebookEdit or shell writes (redirects, tee, sed -i). Add Edit(\(spec)) for those."))
                }
            case .bash:
                // Claude Code warns at startup about an allow rule with `*` before the
                // subcommand (`git * main`). In deny and ask rules the same shape is fine,
                // and often catches more flag orders, so it isn't flagged there.
                if list == "allow", hasWildcardBeforeSubcommand(spec) {
                    findings.append(LintFinding(kind: .midPatternWildcard, severity: .warning, subject: raw, message: "Claude Code warns at startup about an allow rule with * before the subcommand, and it allows more than it looks. Put the * after the subcommand."))
                }
            }
        }

        if let value = permissions["defaultMode"], !(value is String) {
            findings.append(LintFinding(kind: .wrongType, severity: .error, subject: "permissions.defaultMode", message: "defaultMode must be a string such as \"default\"."))
        }
        // "manual" is a documented alias for "default".
        if let value = permissions["defaultMode"] as? String, PermissionMode(rawValue: value) == nil, value != "manual" {
            findings.append(LintFinding(kind: .wrongType, severity: .error, subject: "permissions.defaultMode", message: "\"\(value)\" isn't a permission mode; use default (or manual), acceptEdits, plan, auto, dontAsk or bypassPermissions."))
        }
        let mode = permissions["defaultMode"] as? String
        if scope.isProject, let mode, mode == "auto" || mode == "bypassPermissions" {
            let message = mode == "auto"
                ? "\"auto\" in project settings isn't applied: Claude Code falls back to the built-in default (auto on v2.1.283+), even over a user-settings defaultMode. Remove it and set the start mode in managed settings."
                : "\"bypassPermissions\" in project settings isn't applied: the session starts in Manual mode. Remove it, and disable bypass in managed settings."
            findings.append(LintFinding(kind: .startModeIgnoredInProject, severity: .error, subject: "permissions.defaultMode", message: message))
        }
        if let value = root["autoMode"], !(value is [String: Any]) {
            findings.append(LintFinding(kind: .wrongType, severity: .error, subject: "autoMode", message: "autoMode must be an object with environment, allow, soft_deny and hard_deny lists."))
        }
        if let autoMode = root["autoMode"] as? [String: Any] {
            if scope.isProject {
                findings.append(LintFinding(kind: .autoModeIgnoredInProject, severity: .error, subject: "autoMode", message: "The classifier doesn't read autoMode from project settings. Move it to managed settings."))
            }
            for key in ["environment", "allow", "soft_deny", "hard_deny"] {
                if let value = autoMode[key], !(value is [String]) {
                    findings.append(LintFinding(kind: .wrongType, severity: .error, subject: "autoMode.\(key)", message: "\(key) must be an array of prose strings."))
                }
                if let list = autoMode[key] as? [String], !list.contains(ManagedSettingsCompiler.defaultsToken) {
                    let effect = scope.isProject
                        ? "Without \"$defaults\" this list would replace the built-in rules once moved to user or managed settings."
                        : "Without \"$defaults\" this list replaces the built-in rules instead of adding to them."
                    findings.append(LintFinding(kind: .missingDefaults, severity: .error, subject: "autoMode.\(key)", message: effect))
                }
            }
        }
        if scope == .managed {
            if permissions["disableBypassPermissionsMode"] as? String != "disable" {
                findings.append(LintFinding(kind: .bypassNotDisabled, severity: .warning, subject: "permissions.disableBypassPermissionsMode", message: "Anyone can still start with --dangerously-skip-permissions. Set it to \"disable\"."))
            }
            if mode == nil, permissions["disableAutoMode"] as? String != "disable" {
                findings.append(LintFinding(kind: .autoStartsByDefault, severity: .info, subject: "permissions.defaultMode", message: "No start mode set: interactive terminal and VS Code sessions start in auto mode (Claude Code v2.1.283+) where the model supports it. Make that a decision."))
            }
        }
        // A rule listed twice yields one finding, so `id` stays unique.
        var seen = Set<String>()
        let unique = findings.filter { seen.insert($0.id).inserted }
        return unique.sorted { ($0.severity, $1.id) > ($1.severity, $0.id) }
    }

    /// True when a `*` comes before the subcommand and more pattern text follows it
    /// (`git * main`), ignoring a trailing `:*`.
    static func hasWildcardBeforeSubcommand(_ spec: String) -> Bool {
        var text = spec
        if text.hasSuffix(":*") { text = String(text.dropLast(2)) }
        guard let star = text.firstIndex(of: "*") else { return false }
        let before = text[..<star].split(whereSeparator: \.isWhitespace)
        let after = text[text.index(after: star)...]
        return before.count < 2 && after.contains { !$0.isWhitespace && $0 != "*" }
    }
}
