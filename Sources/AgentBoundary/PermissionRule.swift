import Foundation

/// The tools this demo models. Claude Code has more (WebFetch, MCP tools, Agent, ...);
/// an iOS team's signing and release boundary lives almost entirely in these three.
public enum RuleTool: String, Sendable, CaseIterable, Codable {
    case read = "Read"
    case edit = "Edit"
    case bash = "Bash"
}

/// One Claude Code permission rule in its documented `Tool` or `Tool(specifier)` form,
/// for example `Read(~/.appstoreconnect/**)` or `Bash(git push *)`.
public struct PermissionRule: Hashable, Sendable, CustomStringConvertible {
    public let tool: RuleTool
    /// `nil` for a bare tool name, which matches every use of the tool.
    public let specifier: String?

    public init(tool: RuleTool, specifier: String? = nil) {
        self.tool = tool
        self.specifier = specifier
    }

    /// Parses `Read(...)`, `Edit(...)`, `Bash(...)` or a bare tool name.
    /// Returns `nil` for unknown tools, unbalanced parentheses or an empty specifier.
    public init?(parsing raw: String) {
        let text = raw.trimmingCharacters(in: .whitespaces)
        if let tool = RuleTool(rawValue: text) {
            self.init(tool: tool)
            return
        }
        guard let open = text.firstIndex(of: "("), text.hasSuffix(")") else { return nil }
        guard let tool = RuleTool(rawValue: String(text[..<open])) else { return nil }
        let inner = text[text.index(after: open)..<text.index(before: text.endIndex)]
        guard !inner.isEmpty else { return nil }
        self.init(tool: tool, specifier: String(inner))
    }

    public var description: String {
        guard let specifier else { return tool.rawValue }
        return "\(tool.rawValue)(\(specifier))"
    }
}

/// Something an agent wants to do, as the permission layer sees it.
public enum AgentAction: Hashable, Sendable {
    case read(String)
    case edit(String)
    case bash(String)

    public var tool: RuleTool {
        switch self {
        case .read: return .read
        case .edit: return .edit
        case .bash: return .bash
        }
    }

    public var argument: String {
        switch self {
        case .read(let value), .edit(let value), .bash(let value): return value
        }
    }
}
