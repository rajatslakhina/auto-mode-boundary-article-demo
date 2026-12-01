import Testing
@testable import AgentBoundary

@Suite struct PermissionRuleTests {
    @Test func parsesBareAndSpecifiedRules() throws {
        #expect(PermissionRule(parsing: "Bash") == PermissionRule(tool: .bash))
        let rule = try #require(PermissionRule(parsing: "Read(~/.appstoreconnect/**)"))
        #expect(rule.tool == .read)
        #expect(rule.specifier == "~/.appstoreconnect/**")
        #expect(rule.description == "Read(~/.appstoreconnect/**)")
    }

    @Test(arguments: ["Read(", "Read()", "WebFetch(domain:x.com)", "Bash(git push", ""])
    func rejectsMalformedOrUnmodelledRules(raw: String) {
        #expect(PermissionRule(parsing: raw) == nil)
    }
}

@Suite struct PathMatchingTests {
    let matcher = RuleMatcher(context: PathContext(home: "/Users/dev", workingDirectory: "/Users/dev/Code/Shop"))

    func denies(_ pattern: String, _ action: AgentAction) -> Bool {
        let tool: RuleTool = action.tool == .bash ? .read : action.tool
        if case .denied = matcher.evaluate(action, against: RuleSet(deny: [PermissionRule(tool: tool, specifier: pattern)])) { return true }
        return false
    }

    @Test func bareNameMatchesAtAnyDepthUnderWorkingDirectory() {
        #expect(denies("*.p12", .read("dist.p12")))
        #expect(denies("*.p12", .read("certs/ci/dist.p12")))
        #expect(!denies("*.p12", .read("certs/dist.p12.md")))
    }

    @Test func doubleSlashIsAbsoluteAndSingleSlashAnchorsAtSettingsRoot() {
        #expect(denies("//Users/dev/secrets/**", .read("/Users/dev/secrets/key.txt")))
        // The classic mistake: a single slash is NOT the filesystem root.
        #expect(!denies("/Users/dev/secrets/**", .read("/Users/dev/secrets/key.txt")))
        #expect(denies("/Users/dev/secrets/**", .read("/Users/dev/Code/Shop/Users/dev/secrets/key.txt")))
    }

    @Test func tildeExpandsInRulesAndActions() {
        #expect(denies("~/.appstoreconnect/**", .read("~/.appstoreconnect/private_keys/AuthKey_X.p8")))
        #expect(denies("~/.appstoreconnect/**", .read("/Users/dev/.appstoreconnect/AuthKey_X.p8")))
    }

    @Test func dotDotCannotWalkAroundARule() {
        #expect(denies("Production.xcconfig", .edit("Features/../Config/Production.xcconfig")))
        #expect(denies("~/.appstoreconnect/**", .read("../../.appstoreconnect/AuthKey_X.p8")))
        // `..` never climbs above the root.
        #expect(denies("//etc/hosts", .read("/../../etc/hosts")))
    }

    @Test func pathsWithSpacesMatch() {
        #expect(denies("~/Library/MobileDevice/Provisioning Profiles/**", .read("~/Library/MobileDevice/Provisioning Profiles/abc.mobileprovision")))
    }

    @Test func relativePatternWithSlashIsAnchoredForAllowButAnyDepthForDeny() {
        let allow = RuleSet(allow: [PermissionRule(tool: .edit, specifier: "src/**")])
        #expect(matcher.evaluate(.edit("src/App.swift"), against: allow) == .allowed(PermissionRule(tool: .edit, specifier: "src/**")))
        #expect(matcher.evaluate(.edit("Modules/src/App.swift"), against: allow) == .autoApproved)
        #expect(denies("private_keys/**", .read("fastlane/private_keys/AuthKey_X.p8")))
    }

    @Test func multiSegmentRelativePatternsAreAnchored() {
        // Only `name/**` matches at any depth for deny; `config/secrets/**` is anchored.
        #expect(denies("config/secrets/**", .read("config/secrets/x")))
        #expect(!denies("config/secrets/**", .read("Modules/config/secrets/x")))
        #expect(denies("secrets/**", .read("Modules/secrets/x")))
    }

    @Test func dotSlashIsAnchoredAtWorkingDirectoryInEveryList() {
        #expect(denies("./secrets/**", .read("secrets/a.txt")))
        #expect(!denies("./secrets/**", .read("Modules/secrets/a.txt")))
    }

    @Test func singleSlashFollowsTheSettingsRoot() {
        // In user settings, `/x` anchors at ~/.claude, per the docs' example.
        let user = RuleMatcher(context: PathContext(home: "/Users/dev", workingDirectory: "/Users/dev/Code/Shop", settingsRoot: "/Users/dev/.claude"))
        let rules = RuleSet(deny: [PermissionRule(tool: .read, specifier: "/secrets/**")])
        #expect(user.evaluate(.read("~/.claude/secrets/token"), against: rules) == .denied(PermissionRule(tool: .read, specifier: "/secrets/**")))
        #expect(user.evaluate(.read("secrets/token"), against: rules) == .autoApproved)
    }

    @Test func autoModeDefaultsForUnmatchedActions() {
        let none = RuleSet()
        #expect(matcher.evaluate(.read("/etc/hosts"), against: none) == .autoApproved)
        #expect(matcher.evaluate(.edit("Features/A.swift"), against: none) == .autoApproved)
        #expect(matcher.evaluate(.edit("/Users/dev/Other/A.swift"), against: none) == .classifier)
        #expect(matcher.evaluate(.edit("../Other/A.swift"), against: none) == .classifier)
        #expect(matcher.evaluate(.bash("ls -la && pwd"), against: none) == .autoApproved)
        #expect(matcher.evaluate(.bash("git status"), against: none) == .autoApproved)
        #expect(matcher.evaluate(.bash("git push"), against: none) == .classifier)
        #expect(matcher.evaluate(.bash("echo x > notes.txt"), against: none) == .classifier)
        #expect(matcher.evaluate(.bash("sed -i s/a/b/ f.txt"), against: none) == .classifier)
        #expect(matcher.evaluate(.bash("ls && make"), against: none) == .classifier)
    }

    @Test func readDenyAlsoBlocksEditButEditRuleIsPreferred() {
        let read = PermissionRule(tool: .read, specifier: "*.p12")
        let edit = PermissionRule(tool: .edit, specifier: "*.p12")
        #expect(matcher.evaluate(.edit("dist.p12"), against: RuleSet(deny: [read])) == .denied(read))
        #expect(matcher.evaluate(.edit("dist.p12"), against: RuleSet(deny: [read, edit])) == .denied(edit))
        // Only deny rules carry over; a Read ask rule doesn't cover edits.
        #expect(matcher.evaluate(.edit("dist.p12"), against: RuleSet(ask: [read])) == .autoApproved)
    }
}
