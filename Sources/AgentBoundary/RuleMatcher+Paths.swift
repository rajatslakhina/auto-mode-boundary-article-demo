import Foundation

extension RuleMatcher {
    /// Turns a rule's path pattern into an absolute glob, following the documented prefixes:
    /// `//x` is absolute, `~/x` is under home, `/x` is under the settings root,
    /// `./x` is under the working directory. A bare name (no `/`) matches at any depth
    /// under the working directory. A single-segment directory pattern such as `secrets/**`
    /// matches at any depth for deny and ask, but only at the working directory for allow.
    /// Every other relative shape (`config/secrets/**`) is anchored at the working directory.
    /// (This model anchors `./x` at the working directory in every list.)
    func absolutePattern(for pattern: String, list: List) -> String {
        if pattern.hasPrefix("//") { return String(pattern.dropFirst()) }
        if pattern.hasPrefix("~/") { return context.home + pattern.dropFirst(1) }
        if pattern.hasPrefix("/") { return context.settingsRoot + pattern }
        if pattern.hasPrefix("./") { return context.workingDirectory + "/" + pattern.dropFirst(2) }
        if !pattern.contains("/") || (list != .allow && Self.isSingleSegmentDirectory(pattern)) {
            return context.workingDirectory + "/**/" + pattern
        }
        return context.workingDirectory + "/" + pattern
    }

    /// `name/**`: one directory segment followed by `/**`.
    static func isSingleSegmentDirectory(_ pattern: String) -> Bool {
        guard pattern.hasSuffix("/**") else { return false }
        return !pattern.dropLast(3).contains("/")
    }

    func pathMatches(pattern: String, path: String, list: List) -> Bool {
        let glob = Self.segments(of: absolutePattern(for: pattern, list: list))
        let target = normalize(path)
        return Self.globMatch(glob[...], target[...])
    }

    /// Expands `~/`, joins relative paths to the working directory and resolves
    /// `.` and `..` (never above `/`).
    func normalize(_ path: String) -> [Substring] {
        var full = path
        if full.hasPrefix("~/") { full = context.home + full.dropFirst(1) }
        else if !full.hasPrefix("/") { full = context.workingDirectory + "/" + full }
        var stack: [Substring] = []
        for part in full.split(separator: "/") where part != "." {
            if part == ".." { _ = stack.popLast() } else { stack.append(part) }
        }
        return stack
    }

    static func segments(of path: String) -> [Substring] {
        path.split(separator: "/").filter { $0 != "." }
    }

    /// `**` matches zero or more whole segments; `*` and `?` match within one segment.
    static func globMatch(_ pattern: ArraySlice<Substring>, _ path: ArraySlice<Substring>) -> Bool {
        guard let head = pattern.first else { return path.isEmpty }
        if head == "**" {
            let rest = pattern.dropFirst()
            var remaining = path
            while true {
                if globMatch(rest, remaining) { return true }
                guard !remaining.isEmpty else { return false }
                remaining = remaining.dropFirst()
            }
        }
        guard let first = path.first, wildcardMatch(Array(head), Array(first), singleCharacter: true) else { return false }
        return globMatch(pattern.dropFirst(), path.dropFirst())
    }

    /// Matches `*` (any run of characters) and, when `singleCharacter` is true, `?` (one character).
    static func wildcardMatch(_ pattern: [Character], _ text: [Character], singleCharacter: Bool) -> Bool {
        var p = 0, t = 0
        var star = -1, mark = 0
        while t < text.count {
            if p < pattern.count, pattern[p] != "*",
               pattern[p] == text[t] || (singleCharacter && pattern[p] == "?") {
                p += 1; t += 1
            } else if p < pattern.count, pattern[p] == "*" {
                star = p; mark = t; p += 1
            } else if star >= 0 {
                p = star + 1; mark += 1; t = mark
            } else {
                return false
            }
        }
        while p < pattern.count, pattern[p] == "*" { p += 1 }
        return p == pattern.count
    }
}
