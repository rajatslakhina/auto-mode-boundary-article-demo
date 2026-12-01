import Foundation

/// Where relative paths and `~` resolve. `settingsRoot` is the directory a single
/// leading `/` anchors to: per the Claude Code docs, a project's working directory
/// for project settings and `~/.claude` for user settings.
public struct PathContext: Sendable, Equatable {
    public let home: String
    public let workingDirectory: String
    public let settingsRoot: String

    public init(home: String, workingDirectory: String, settingsRoot: String? = nil) {
        self.home = home
        self.workingDirectory = workingDirectory
        self.settingsRoot = settingsRoot ?? workingDirectory
    }
}

/// How a rule list resolves one action. `autoApproved` means no rule matched but
/// auto mode approves it by default (a file read, an edit inside the working
/// directory, or a built-in read-only command). Where server-side review is on (the
/// default on cloud providers, LLM gateways, telemetry-off and Anthropic-hosted cloud
/// sessions, and rolling out on direct API connections), edits and read-only commands still
/// wait for that review, which can block them. `classifier` means no rule matched and it
/// isn't in that set, so in auto mode the classifier decides — not your spec.
public enum Verdict: Equatable, Sendable {
    case denied(PermissionRule)
    case asked(PermissionRule)
    case allowed(PermissionRule)
    case autoApproved
    case classifier

    public var label: String {
        switch self {
        case .denied: return "Denied by rule"
        case .asked: return "Asks a human"
        case .allowed: return "Allowed by rule"
        case .autoApproved: return "Approved by default"
        case .classifier: return "Classifier decides"
        }
    }

    public var rule: PermissionRule? {
        switch self {
        case .denied(let rule), .asked(let rule), .allowed(let rule): return rule
        case .autoApproved, .classifier: return nil
        }
    }
}

public struct RuleSet: Sendable, Equatable {
    public var deny: [PermissionRule]
    public var ask: [PermissionRule]
    public var allow: [PermissionRule]

    public init(deny: [PermissionRule] = [], ask: [PermissionRule] = [], allow: [PermissionRule] = []) {
        self.deny = deny
        self.ask = ask
        self.allow = allow
    }
}

/// A deliberately small, readable model of the documented rule semantics:
/// deny, then ask, then allow; first match wins; specificity doesn't reorder them.
///
/// It is a planning aid for reviewing a spec, not Claude Code's matcher. Where the
/// docs leave a detail open, this model picks one and says so in a comment.
public struct RuleMatcher: Sendable {
    public let context: PathContext

    public init(context: PathContext) {
        self.context = context
    }

    public func evaluate(_ action: AgentAction, against rules: RuleSet) -> Verdict {
        if let rule = firstMatch(action, in: rules.deny, list: .deny) { return .denied(rule) }
        if let rule = firstMatch(action, in: rules.ask, list: .ask) { return .asked(rule) }
        if case .bash(let command) = action {
            // Every subcommand must be covered, each by any allow rule or by being a
            // built-in read-only command. Allow rules don't match past variable
            // assignments here (the docs only let known-safe variables through).
            let parts = Self.subcommands(of: command).map { Self.stripWrappers($0, assignments: false) }.filter { !$0.isEmpty }
            guard !parts.isEmpty else { return .classifier }
            var firstAllow: PermissionRule?
            for part in parts {
                if let rule = rules.allow.first(where: { Self.bashRule($0, matches: part) }) {
                    firstAllow = firstAllow ?? rule
                } else if !Self.isReadOnly(part) {
                    return .classifier
                }
            }
            return firstAllow.map(Verdict.allowed) ?? .autoApproved
        }
        if let rule = firstMatch(action, in: rules.allow, list: .allow) { return .allowed(rule) }
        return isAutoApprovedByDefault(action) ? .autoApproved : .classifier
    }

    static func bashRule(_ rule: PermissionRule, matches command: String) -> Bool {
        guard rule.tool == .bash else { return false }
        guard let pattern = rule.specifier else { return true }
        return commandMatches(pattern: pattern, command: command)
    }

    /// Built-in read-only commands named in the permissions docs (the full set isn't listed there).
    static let readOnlyCommands: Set<String> = ["ls", "cat", "echo", "pwd", "head", "tail", "grep", "find", "wc", "which", "diff", "stat", "du", "cd"]
    static let readOnlyGit: [String] = ["git status", "git diff", "git log", "git show"]
    /// `find` flags that execute, delete or write, which the docs say can't be auto-approved.
    static let unsafeFindFlags: Set<String> = ["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls", "-files0-from"]

    /// A subcommand (already wrapper-stripped) that is a built-in read-only command and writes nothing.
    static func isReadOnly(_ part: String) -> Bool {
        guard namedFiles(of: part).writes.isEmpty else { return false }
        // A variable or substitution makes the paths unknowable here, so don't approve it.
        guard !part.contains("$"), !part.contains("`") else { return false }
        let words = tokens(of: part)
        // Only bare names or the system locations count as the built-in command; an
        // agent-written `./cat` doesn't.
        guard let first = words.first,
              !first.contains("/") || first.hasPrefix("/bin/") || first.hasPrefix("/usr/bin/") else { return false }
        let program = (first as NSString).lastPathComponent
        if program == "git" {
            // `--output=<file>` makes git diff/log write a file.
            guard !words.contains(where: { $0.hasPrefix("--output") }) else { return false }
            return readOnlyGit.contains { commandMatches(pattern: $0 + " *", command: part) }
        }
        if program == "find", words.contains(where: unsafeFindFlags.contains) { return false }
        return readOnlyCommands.contains(program)
    }

    /// Per the permission modes docs, auto mode approves file reads, edits inside the working
    /// directory and read-only commands without the classifier. Where server-side review is on
    /// (see `Verdict`), edits and read-only commands still wait for it, and it can block them. Not modelled: protected paths, symlinks, the first-read prompt,
    /// `blockReadsOutsideWorkingDirectories`.
    func isAutoApprovedByDefault(_ action: AgentAction) -> Bool {
        switch action {
        case .read:
            return true
        case .edit(let path):
            let root = Self.segments(of: context.workingDirectory)
            return normalize(path).starts(with: root)
        case .bash(let command):
            let parts = Self.subcommands(of: command).map { Self.stripWrappers($0, assignments: false) }.filter { !$0.isEmpty }
            return !parts.isEmpty && parts.allSatisfy(Self.isReadOnly)
        }
    }

    enum List { case deny, ask, allow }

    private func firstMatch(_ action: AgentAction, in rules: [PermissionRule], list: List) -> PermissionRule? {
        // For an edit, prefer an Edit rule, then a Read deny (which also blocks Edit/Write).
        if case .edit = action, let rule = rules.first(where: { $0.tool == .edit && matches($0, action, list: list) }) {
            return rule
        }
        return rules.first { matches($0, action, list: list) }
    }

    func matches(_ rule: PermissionRule, _ action: AgentAction, list: List) -> Bool {
        switch action {
        case .read(let path), .edit(let path):
            // Per the permissions docs, a Read deny rule also blocks the Edit and Write
            // tools on the same path (not NotebookEdit or shell writes).
            let readDenyCoversEdit = action.tool == .edit && rule.tool == .read && list == .deny
            guard rule.tool == action.tool || readDenyCoversEdit else { return false }
            guard let pattern = rule.specifier else { return true }
            return pathMatches(pattern: pattern, path: path, list: list)
        case .bash(let command):
            // Deny and ask match after the documented wrapper stripping, including past
            // any leading variable assignment, and apply when any subcommand matches.
            // (Bash allow rules are resolved per subcommand in `evaluate`.)
            let parts = Self.subcommands(of: command).map { Self.stripWrappers($0, assignments: list != .allow) }.filter { !$0.isEmpty }
            guard !parts.isEmpty else { return false }
            if rule.tool == .bash {
                guard list != .allow else { return false }
                return parts.contains { Self.bashRule(rule, matches: $0) }
            }
            // Read and Edit deny/ask rules also cover files named by recognized
            // file commands and redirection targets: Read rules see what is read
            // (`cat`, `head`, `tail`, `sed`, `<`), Edit rules what is written
            // (`>`, `>>`, `tee`). They can't see inside `python3 script.py`,
            // which is the gap the article is about.
            guard list != .allow else { return false }
            let named = parts.map(Self.namedFiles)
            let paths = rule.tool == .read ? named.flatMap(\.reads) : named.flatMap(\.writes)
            // A bare `Read` or `Edit` rule covers every file a command names.
            guard let pattern = rule.specifier else { return !paths.isEmpty }
            return paths.contains { pathMatches(pattern: pattern, path: $0, list: list) }
        }
    }
}
