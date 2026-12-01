import Foundation

/// Files a shell subcommand names, split by direction.
public struct NamedFiles: Equatable, Sendable {
    /// Operands of recognized read commands and `<` input redirects. Checked against Read rules.
    public var reads: [String] = []
    /// Output redirect targets and `tee` operands. Checked against Edit rules.
    public var writes: [String] = []

    public init(reads: [String] = [], writes: [String] = []) {
        self.reads = reads
        self.writes = writes
    }
}

extension RuleMatcher {
    /// File commands whose named paths are checked against Read/Edit deny and ask rules.
    /// The docs name cat, head, tail, sed and tee as examples; this model also treats
    /// grep's file operands as reads, since grep prints what it matches.
    static let readCommands: Set<String> = ["cat", "head", "tail", "sed", "grep"]
    static let writeCommands: Set<String> = ["tee"]

    /// `*` matches any text, including spaces. A trailing `:*` means the same as a
    /// trailing ` *`. The space matters: `ls *` does not match `lsof`.
    /// A trailing ` *` also matches the bare command, as the permissions docs' table shows
    /// (`Bash(npm run *)` matches `npm run`).
    static func commandMatches(pattern rawPattern: String, command rawCommand: String) -> Bool {
        var pattern = collapseWhitespace(rawPattern)
        if pattern.hasSuffix(":*") { pattern = String(pattern.dropLast(2)) + " *" }
        let command = collapseWhitespace(rawCommand)
        if pattern.hasSuffix(" *"), command == String(pattern.dropLast(2)) { return true }
        return wildcardMatch(Array(pattern), Array(command), singleCharacter: false)
    }

    static func collapseWhitespace(_ text: String) -> String {
        text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }

    /// Splits on `&&`, `||`, `;`, `|`, a lone `&` (background) and newlines outside quotes.
    /// The contents of `$( … )` and backticks are added as subcommands of their own, so a
    /// command hidden in a substitution is still checked. Not modelled: backslash escapes,
    /// `eval`, `sh -c '…'` and other ways a shell can build a command at run time.
    static func subcommands(of command: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var quote: Character?
        let chars = Array(command)
        var i = 0
        func flush() { parts.append(current); current = "" }
        while i < chars.count {
            let c = chars[i]
            let next: Character? = i + 1 < chars.count ? chars[i + 1] : nil
            let previous: Character? = i > 0 ? chars[i - 1] : nil
            if quote == "'" {
                current.append(c)
                if c == "'" { quote = nil }
            } else if c == "$" || ((c == "<" || c == ">") && quote == nil), next == "(", let close = matchingParen(chars, from: i + 1) {
                // `$( … )` command substitution, and `<( … )` / `>( … )` process substitution.
                parts += subcommands(of: String(chars[(i + 2)..<close]))
                current += String(chars[i...close])
                i = close
            } else if c == "`", let close = chars[(i + 1)...].firstIndex(of: "`") {
                parts += subcommands(of: String(chars[(i + 1)..<close]))
                current += String(chars[i...close])
                i = close
            } else if quote == "\"" {
                current.append(c)
                if c == "\"" { quote = nil }
            } else if c == "'" || c == "\"" {
                quote = c
                current.append(c)
            } else if c == ";" || c == "\n" {
                flush()
            } else if c == "|" || c == "&" {
                // `&` next to `>` is a redirect (`2>&1`, `&>file`), not a separator.
                if c == "&", previous == ">" || next == ">" {
                    current.append(c)
                } else {
                    flush()
                    if next == c { i += 1 }
                }
            } else {
                current.append(c)
            }
            i += 1
        }
        flush()
        return parts.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// Wrappers the permissions docs say Claude Code strips before matching Bash rules.
    static let strippedWrappers: Set<String> = ["timeout", "time", "nice", "nohup", "stdbuf", "command", "builtin", "noglob"]
    /// Wrapper flags that take a separate value (`nice -n 10`, `timeout -s KILL`, `stdbuf -o L`).
    static let wrapperFlagsWithValue: Set<String> = ["-n", "-s", "-k", "-i", "-o", "-e"]
    static let controlKeywords: Set<String> = ["do", "then", "else", "elif", "if", "while", "until", "!"]
    static let closingKeywords: Set<String> = ["done", "fi", "esac"]

    /// Removes subshell/brace/control-flow framing, the documented wrappers (`timeout 30`,
    /// `nice -n 10`, `nohup`, `command`, bare `xargs`, ...) and, when `assignments` is true,
    /// leading `NAME=value` assignments. Returns "" for a bare `done`/`fi`/`esac`.
    static func stripWrappers(_ subcommand: String, assignments: Bool) -> String {
        var words = tokens(of: subcommand)
        func trimFraming() {
            while let first = words.first, first.hasPrefix("(") || first.hasPrefix("{") {
                let rest = String(first.drop { $0 == "(" || $0 == "{" })
                if rest.isEmpty { words.removeFirst() } else { words[0] = rest; break }
            }
            while let last = words.last, last.hasSuffix(")") || last.hasSuffix("}") {
                let rest = String(last.reversed().drop { $0 == ")" || $0 == "}" }.reversed())
                if rest.isEmpty { words.removeLast() } else { words[words.count - 1] = rest; break }
            }
        }
        trimFraming()
        while let first = words.first {
            if controlKeywords.contains(first) {
                words.removeFirst(); trimFraming(); continue
            }
            if assignments, isAssignment(first) {
                words.removeFirst(); continue
            }
            if first == "xargs", words.count > 1, !words[1].hasPrefix("-") {
                words.removeFirst(); continue
            }
            if strippedWrappers.contains(first) {
                if first == "command", words.count > 1, words[1] == "-v" || words[1] == "-V" { break }
                words.removeFirst()
                while let flag = words.first, flag.hasPrefix("-") {
                    words.removeFirst()
                    if wrapperFlagsWithValue.contains(flag), !words.isEmpty { words.removeFirst() }
                }
                if first == "timeout", let duration = words.first, duration.first?.isNumber == true { words.removeFirst() }
                continue
            }
            break
        }
        if words.count == 1, let only = words.first, closingKeywords.contains(only) { return "" }
        // Re-quote empty or spaced words so a later tokenization sees the same words.
        return words.map { $0.isEmpty || $0.contains(where: \.isWhitespace) ? "'\($0)'" : $0 }.joined(separator: " ")
    }

    static func isAssignment(_ word: String) -> Bool {
        guard let equals = word.firstIndex(of: "="), equals != word.startIndex else { return false }
        let name = word[..<equals]
        guard let head = name.first, head.isLetter || head == "_" else { return false }
        return name.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
    }

    /// Index of the `)` closing the `(` at `open`, or `nil` when unbalanced.
    private static func matchingParen(_ chars: [Character], from open: Int) -> Int? {
        var depth = 0
        for index in open..<chars.count {
            if chars[index] == "(" { depth += 1 }
            if chars[index] == ")" {
                depth -= 1
                if depth == 0 { return index }
            }
        }
        return nil
    }

    /// Whitespace tokens with surrounding quotes removed.
    static func tokens(of command: String) -> [String] {
        var result: [String] = []
        var current = ""
        var quote: Character?
        var inToken = false
        for c in command {
            if let open = quote {
                if c == open { quote = nil } else { current.append(c) }
            } else if c == "'" || c == "\"" {
                quote = c; inToken = true
            } else if c.isWhitespace {
                if inToken { result.append(current); current = ""; inToken = false }
            } else {
                current.append(c); inToken = true
            }
        }
        if inToken { result.append(current) }
        return result
    }

    static let outputRedirects = [">>", "2>", "&>", ">"]

    /// Paths a subcommand names, split into reads and writes.
    static func namedFiles(of subcommand: String) -> NamedFiles {
        let words = tokens(of: subcommand)
        var files = NamedFiles()
        var operands: [String] = []
        let program0 = words.first.map { ($0 as NSString).lastPathComponent }
        // sed and grep take their script/pattern as the first operand unless -e or -f gives it.
        let isSed = program0 == "sed" || program0 == "grep"
        var sedScriptGiven = false
        var index = 0
        while index < words.count {
            let word = words[index]
            if isSed, index > 0 {
                // `-e script` / `-f file` (separate or attached) carry the script, so no
                // operand is the script; `-f`'s value is a file sed reads.
                if ["-e", "-f", "--expression", "--regexp", "--file"].contains(word) {
                    sedScriptGiven = true
                    if word == "-f" || word == "--file", index + 1 < words.count { files.reads.append(words[index + 1]) }
                    index += 2
                    continue
                }
                if word.hasPrefix("--expression=") || word.hasPrefix("--regexp=") || (word.hasPrefix("-e") && word.count > 2) {
                    sedScriptGiven = true; index += 1; continue
                }
                // A short-flag cluster ending in e or f (`-ve PATTERN`, `-nf script`) takes the
                // next word as the script or pattern.
                if word.hasPrefix("-"), !word.hasPrefix("--"), word.count > 2,
                   word.dropFirst().allSatisfy(\.isLetter), let last = word.last, last == "e" || last == "f" {
                    sedScriptGiven = true
                    if last == "f", index + 1 < words.count { files.reads.append(words[index + 1]) }
                    index += 2
                    continue
                }
                if word.hasPrefix("--file=") {
                    sedScriptGiven = true; files.reads.append(String(word.dropFirst("--file=".count))); index += 1; continue
                }
            }
            if outputRedirects.contains(word) || word == "<" {
                if index + 1 < words.count {
                    if word == "<" { files.reads.append(words[index + 1]) } else { files.writes.append(words[index + 1]) }
                }
                index += 2
                continue
            }
            if let target = attachedRedirect(word, prefixes: outputRedirects) {
                if !target.hasPrefix("&") { files.writes.append(target) }  // `2>&1` names no file
            } else if let source = attachedRedirect(word, prefixes: ["<"]) {
                files.reads.append(source)
            } else if index > 0, !word.hasPrefix("-") {
                operands.append(word)
            }
            index += 1
        }
        guard let program = words.first.map({ ($0 as NSString).lastPathComponent }) else { return files }
        if readCommands.contains(program) {
            // sed's first operand is its script, not a file. `sed -i` (any form, including
            // BSD `-i ''` and `-i.bak`) and `--in-place` also write those files.
            let fileOperands: [String]
            if program == "sed", !sedScriptGiven {
                // BSD `sed -i ''` leaves an empty token that isn't the script.
                fileOperands = Array(operands.filter { !$0.isEmpty }.dropFirst())
            } else if program == "grep", !sedScriptGiven {
                // grep's pattern may be empty (`grep '' file`), so drop before filtering.
                fileOperands = operands.dropFirst().filter { !$0.isEmpty }
            } else {
                fileOperands = operands.filter { !$0.isEmpty }
            }
            files.reads += fileOperands
            if program == "sed", words.dropFirst().contains(where: { $0.hasPrefix("-i") || $0.hasPrefix("--in-place") }) {
                files.writes += fileOperands
            }
        } else if writeCommands.contains(program) {
            files.writes += operands
        }
        return files
    }

    private static func attachedRedirect(_ word: String, prefixes: [String]) -> String? {
        for prefix in prefixes where word.hasPrefix(prefix) && word.count > prefix.count {
            return String(word.dropFirst(prefix.count))
        }
        return nil
    }
}
