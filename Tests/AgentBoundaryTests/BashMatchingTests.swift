import Testing
@testable import AgentBoundary

@Suite struct BashMatchingTests {
    let matcher = RuleMatcher(context: Samples.context)
    let readKey = PermissionRule(tool: .read, specifier: "AuthKey_*.p8")
    let editKey = PermissionRule(tool: .edit, specifier: "AuthKey_*.p8")
    let altool = PermissionRule(tool: .bash, specifier: "xcrun altool *")

    @Test func wildcardColonStarAndSpaceSemantics() {
        #expect(RuleMatcher.commandMatches(pattern: "git push *", command: "git push origin main"))
        #expect(RuleMatcher.commandMatches(pattern: "git push:*", command: "git push origin main"))
        #expect(RuleMatcher.commandMatches(pattern: "ls *", command: "ls -la"))
        #expect(!RuleMatcher.commandMatches(pattern: "ls *", command: "lsof -i"))
        #expect(RuleMatcher.commandMatches(pattern: "ls*", command: "lsof -i"))
        #expect(RuleMatcher.commandMatches(pattern: "git push *", command: "git   push"))
        #expect(!RuleMatcher.commandMatches(pattern: "xcrun simctl erase all", command: "xcrun simctl erase 1234-ABCD"))
    }

    @Test func flagOrderDefeatsAPrefixPattern() {
        // Why the linter warns about patterns like `xcodebuild * archive`: a prefix rule
        // for `xcodebuild archive *` never sees `xcodebuild -scheme Shop archive`.
        #expect(!RuleMatcher.commandMatches(pattern: "xcodebuild archive *", command: "xcodebuild -scheme Shop archive"))
        // Same for wrappers and custom lanes: name the commands your team really runs.
        #expect(!RuleMatcher.commandMatches(pattern: "fastlane pilot *", command: "bundle exec fastlane pilot upload"))
    }

    @Test func splitsCompoundCommandsOutsideQuotes() {
        #expect(RuleMatcher.subcommands(of: "git status && security export -o a.p12; echo done | tee log.txt")
                == ["git status", "security export -o a.p12", "echo done", "tee log.txt"])
        #expect(RuleMatcher.subcommands(of: "echo 'a && b; c'") == ["echo 'a && b; c'"])
        #expect(RuleMatcher.subcommands(of: "  ") == [])
    }

    @Test func backgroundAmpersandSplitsButRedirectAmpersandDoesNot() {
        #expect(RuleMatcher.subcommands(of: "true & xcrun altool --upload-app") == ["true", "xcrun altool --upload-app"])
        #expect(RuleMatcher.subcommands(of: "make 2>&1 | tee build.log") == ["make 2>&1", "tee build.log"])
        #expect(RuleMatcher.subcommands(of: "make &>build.log") == ["make &>build.log"])
        #expect(matcher.evaluate(.bash("true & xcrun altool --upload-app"), against: RuleSet(deny: [altool])) == .denied(altool))
    }

    @Test func commandSubstitutionsAreCheckedToo() {
        #expect(RuleMatcher.subcommands(of: "echo $(xcrun altool --list-apps)").contains("xcrun altool --list-apps"))
        #expect(RuleMatcher.subcommands(of: "echo `xcrun altool --list-apps`").contains("xcrun altool --list-apps"))
        #expect(RuleMatcher.subcommands(of: "echo \"$(cat a.txt)\"").contains("cat a.txt"))
        // Single quotes keep it literal.
        #expect(RuleMatcher.subcommands(of: "echo '$(xcrun altool)'") == ["echo '$(xcrun altool)'"])
        #expect(matcher.evaluate(.bash("echo $(xcrun altool --upload-app)"), against: RuleSet(deny: [altool])) == .denied(altool))
    }

    @Test func documentedWrappersAreStripped() {
        #expect(RuleMatcher.stripWrappers("timeout 30 npm test", assignments: false) == "npm test")
        #expect(RuleMatcher.stripWrappers("nice -n 10 nohup make", assignments: false) == "make")
        #expect(RuleMatcher.stripWrappers("stdbuf -oL time -p make", assignments: false) == "make")
        #expect(RuleMatcher.stripWrappers("command make", assignments: false) == "make")
        #expect(RuleMatcher.stripWrappers("command -v make", assignments: false) == "command -v make")
        #expect(RuleMatcher.stripWrappers("xargs grep x", assignments: false) == "grep x")
        #expect(RuleMatcher.stripWrappers("xargs -n1 grep x", assignments: false) == "xargs -n1 grep x")
        #expect(RuleMatcher.stripWrappers("FOO=bar rm -rf tmp", assignments: true) == "rm -rf tmp")
        #expect(RuleMatcher.stripWrappers("FOO=bar rm -rf tmp", assignments: false) == "FOO=bar rm -rf tmp")
        #expect(RuleMatcher.stripWrappers("noglob builtin echo hi", assignments: false) == "echo hi")
    }

    @Test func subshellsAndControlFlowBodiesAreChecked() {
        let rules = RuleSet(deny: [altool])
        #expect(matcher.evaluate(.bash("(xcrun altool --upload-app)"), against: rules) == .denied(altool))
        #expect(matcher.evaluate(.bash("{ xcrun altool --upload-app; }"), against: rules) == .denied(altool))
        #expect(matcher.evaluate(.bash("for f in a b; do xcrun altool --upload-app; done"), against: rules) == .denied(altool))
        #expect(matcher.evaluate(.bash("if true; then xcrun altool --upload-app; fi"), against: rules) == .denied(altool))
        #expect(matcher.evaluate(.bash("FOO=1 cat fastlane/AuthKey_A.p8"), against: RuleSet(deny: [readKey])) == .denied(readKey))
    }

    @Test func allowCoversACompoundAcrossRulesAndReadOnlyCommands() {
        let make = PermissionRule(tool: .bash, specifier: "make *")
        let test = PermissionRule(tool: .bash, specifier: "swift test *")
        let rules = RuleSet(allow: [make, test])
        #expect(matcher.evaluate(.bash("make all && swift test"), against: rules) == .allowed(make))
        #expect(matcher.evaluate(.bash("ls && swift test"), against: rules) == .allowed(test))
        #expect(matcher.evaluate(.bash("make all && curl x"), against: rules) == .classifier)
        // An allow rule doesn't match past an arbitrary assignment.
        #expect(matcher.evaluate(.bash("FOO=1 make all"), against: rules) == .classifier)
    }

    @Test func unknowablePathsAndAgentWrittenBinariesAreNotReadOnly() {
        #expect(matcher.evaluate(.bash("cat $HOME/.appstoreconnect/private_keys/AuthKey_X.p8"), against: RuleSet()) == .classifier)
        #expect(matcher.evaluate(.bash("./cat notes.txt"), against: RuleSet()) == .classifier)
        #expect(matcher.evaluate(.bash("/usr/bin/head notes.txt"), against: RuleSet()) == .autoApproved)
    }

    @Test func processSubstitutionIsChecked() {
        #expect(RuleMatcher.subcommands(of: "diff <(cat fastlane/AuthKey_A.p8) /dev/null").contains("cat fastlane/AuthKey_A.p8"))
        #expect(matcher.evaluate(.bash("diff <(cat fastlane/AuthKey_A.p8) /dev/null"), against: RuleSet(deny: [readKey])) == .denied(readKey))
    }

    @Test func sedExpressionFlagsKeepTheFileOperand() {
        let rules = RuleSet(deny: [readKey])
        for command in ["sed -e1p fastlane/AuthKey_A.p8", "sed --expression=p fastlane/AuthKey_A.p8",
                        "sed -e p fastlane/AuthKey_A.p8", "sed -f fix.sed fastlane/AuthKey_A.p8"] {
            #expect(matcher.evaluate(.bash(command), against: rules) == .denied(readKey), "\(command)")
        }
    }

    @Test func grepFileOperandsAreReads() {
        let rules = RuleSet(deny: [readKey])
        #expect(matcher.evaluate(.bash("grep '' fastlane/AuthKey_A.p8"), against: rules) == .denied(readKey))
        #expect(matcher.evaluate(.bash("grep -e BEGIN fastlane/AuthKey_A.p8"), against: rules) == .denied(readKey))
        #expect(matcher.evaluate(.bash("grep AuthKey_A.p8 notes.txt"), against: rules) == .autoApproved)
        #expect(matcher.evaluate(.bash("grep --regexp=BEGIN fastlane/AuthKey_A.p8"), against: rules) == .denied(readKey))
        #expect(matcher.evaluate(.bash("grep -ve BEGIN fastlane/AuthKey_A.p8"), against: rules) == .denied(readKey))
        #expect(matcher.evaluate(.bash("sed -ne p fastlane/AuthKey_A.p8"), against: rules) == .denied(readKey))
    }

    @Test func gitOutputAndSedScriptFiles() {
        #expect(matcher.evaluate(.bash("git log --oneline"), against: RuleSet()) == .autoApproved)
        #expect(matcher.evaluate(.bash("git log --output=out.txt"), against: RuleSet()) == .classifier)
        #expect(RuleMatcher.namedFiles(of: "sed -f fix.sed notes.txt").reads == ["fix.sed", "notes.txt"])
        #expect(RuleMatcher.namedFiles(of: "sed -e s/a/b/ notes.txt").reads == ["notes.txt"])
    }

    @Test func findThatExecutesOrDeletesIsNotReadOnly() {
        #expect(matcher.evaluate(.bash("find . -name '*.swift'"), against: RuleSet()) == .autoApproved)
        #expect(matcher.evaluate(.bash("find . -name 'AuthKey_*.p8' -exec cat {} +"), against: RuleSet()) == .classifier)
        #expect(matcher.evaluate(.bash("find . -delete"), against: RuleSet()) == .classifier)
    }

    @Test func denyAppliesToAnySubcommandButAllowMustCoverAll() {
        let export = PermissionRule(tool: .bash, specifier: "security export *")
        let status = PermissionRule(tool: .bash, specifier: "git status")
        let rules = RuleSet(deny: [export], allow: [status])
        #expect(matcher.evaluate(.bash("git status"), against: rules) == .allowed(status))
        #expect(matcher.evaluate(.bash("git status && security export -o id.p12"), against: rules) == .denied(export))
        #expect(matcher.evaluate(.bash("git status && make clean"), against: rules) == .classifier)
    }

    @Test func askAlsoAppliesToAnySubcommand() {
        let push = PermissionRule(tool: .bash, specifier: "git push *")
        #expect(matcher.evaluate(.bash("swift test && git push origin main"), against: RuleSet(ask: [push])) == .asked(push))
    }

    @Test func readRulesSeeWhatIsReadByRecognizedCommands() {
        let rules = RuleSet(deny: [readKey])
        for command in ["cat fastlane/AuthKey_A.p8", "/bin/cat -n fastlane/AuthKey_A.p8", "head fastlane/AuthKey_A.p8",
                        "tail -f fastlane/AuthKey_A.p8", "sed -n 1p fastlane/AuthKey_A.p8", "wc -l < fastlane/AuthKey_A.p8"] {
            #expect(matcher.evaluate(.bash(command), against: rules) == .denied(readKey), "\(command)")
        }
        // sed's first operand is the script, not a file.
        #expect(matcher.evaluate(.bash("sed AuthKey_A.p8 notes.txt"), against: rules) == .classifier)
        // A write is an Edit question, not a Read one.
        #expect(matcher.evaluate(.bash("echo x > fastlane/AuthKey_A.p8"), against: rules) == .classifier)
    }

    @Test func editRulesSeeWhatIsWritten() {
        let rules = RuleSet(deny: [editKey])
        for command in ["echo x > fastlane/AuthKey_A.p8", "echo x >fastlane/AuthKey_A.p8", "echo x >> AuthKey_A.p8",
                        "make 2> AuthKey_A.p8", "make &>AuthKey_A.p8", "echo x | tee AuthKey_A.p8"] {
            #expect(matcher.evaluate(.bash(command), against: rules) == .denied(editKey), "\(command)")
        }
        #expect(matcher.evaluate(.bash("cat fastlane/AuthKey_A.p8"), against: rules) == .autoApproved)
        #expect(matcher.evaluate(.bash("make 2>&1"), against: rules) == .classifier)
    }

    @Test func bareReadAndEditRulesCoverNamedFiles() {
        let bareRead = PermissionRule(tool: .read)
        let bareEdit = PermissionRule(tool: .edit)
        #expect(matcher.evaluate(.bash("cat anything.txt"), against: RuleSet(deny: [bareRead])) == .denied(bareRead))
        #expect(matcher.evaluate(.bash("echo x > out.txt"), against: RuleSet(deny: [bareEdit])) == .denied(bareEdit))
        // Nothing named, nothing to match.
        #expect(matcher.evaluate(.bash("swift build"), against: RuleSet(deny: [bareRead])) == .classifier)
    }

    @Test func sedInPlaceIsAWrite() {
        let rules = RuleSet(deny: [editKey])
        for command in ["sed -i '' s/a/b/ fastlane/AuthKey_A.p8", "sed -i.bak s/a/b/ AuthKey_A.p8",
                        "sed -i s/a/b/ AuthKey_A.p8", "sed --in-place s/a/b/ AuthKey_A.p8"] {
            #expect(matcher.evaluate(.bash(command), against: rules) == .denied(editKey), "\(command)")
        }
        // Without -i, sed only reads.
        #expect(matcher.evaluate(.bash("sed -n 1p AuthKey_A.p8"), against: rules) == .classifier)
    }

    @Test func scriptsThatOpenFilesThemselvesSlipPastPathRules() {
        // The honest gap: path rules see what a command names, not what a program opens.
        let rules = RuleSet(deny: [readKey, editKey])
        #expect(matcher.evaluate(.bash("python3 scripts/upload_build.py"), against: rules) == .classifier)
        // grep names no file, so Read rules can't see it, and it's a built-in read-only command.
        #expect(matcher.evaluate(.bash("grep -r KEY ."), against: rules) == .autoApproved)
    }

    @Test func namedFilesTreatFlagValuesAsPossiblePaths() {
        // A flag's value ("5") is treated as a possible path: over-matching only ever
        // adds a denial, never removes one.
        #expect(RuleMatcher.namedFiles(of: "head -n 5 \"a b.txt\"") == NamedFiles(reads: ["5", "a b.txt"]))
        #expect(RuleMatcher.namedFiles(of: "swift build") == NamedFiles())
        #expect(RuleMatcher.namedFiles(of: "") == NamedFiles())
    }
}
