import Foundation
import Testing
@testable import AgentBoundary

@Suite struct CompilerTests {
    @Test func everyAssetPatternBecomesReadAndEditDeny() {
        let settings = ManagedSettingsCompiler.compile(.iOSTeam)
        for pattern in BoundarySpec.iOSTeam.assets.flatMap(\.patterns) {
            #expect(settings.permissions.deny.contains("Read(\(pattern))"))
            #expect(settings.permissions.deny.contains("Edit(\(pattern))"))
        }
        #expect(settings.permissions.deny.contains("Bash(xcrun altool *)"))
        #expect(settings.permissions.ask.prefix(2) == ["Bash(git push)", "Bash(git push *)"])
        #expect(settings.permissions.deny.contains("Bash(fastlane deliver)"))
        #expect(settings.permissions.deny.contains("Bash(fastlane deliver *)"))
        #expect(BoundarySpec.bothForms(["a b"]) == ["a b", "a b *"])
        #expect(settings.permissions.allow.isEmpty)
        #expect(settings.permissions.disableBypassPermissionsMode == "disable")
        #expect(settings.permissions.defaultMode == nil)
        #expect(settings.allowManagedPermissionRulesOnly == true)
    }

    @Test func presetCompilesTheGitPushGuardHook() throws {
        let settings = ManagedSettingsCompiler.compile(.iOSTeam)
        let group = try #require(settings.hooks?.preToolUse.first)
        #expect(settings.hooks?.preToolUse.count == 1)
        #expect(group.matcher == "Bash")
        #expect(group.hooks == [ManagedSettings.CommandHook(type: "command", command: BoundarySpec.gitPushGuardCommand, onFailure: nil)])
        #expect(settings.allowManagedHooksOnly == nil)
        let json = try ManagedSettingsCompiler.json(settings)
        #expect(json.contains("\"PreToolUse\""))
        #expect(!json.contains("onFailure"))
        #expect(json.contains("python3 \\\"/Library/Application Support/ClaudeCode/hooks/git_push_guard.py\\\""))
    }

    @Test func blockOnFailureEmitsOnFailureBlock() throws {
        var spec = BoundarySpec.iOSTeam
        spec.bashHooksBlockOnFailure = true
        let settings = ManagedSettingsCompiler.compile(spec)
        #expect(settings.hooks?.preToolUse.first?.hooks.first?.onFailure == "block")
        #expect(try ManagedSettingsCompiler.json(settings).contains("\"onFailure\" : \"block\""))
    }

    @Test func noHookCommandsMeansNoHooksKey() throws {
        var spec = BoundarySpec.iOSTeam
        spec.bashHookCommands = []
        spec.managedHooksOnly = true
        let settings = ManagedSettingsCompiler.compile(spec)
        #expect(settings.hooks == nil)
        #expect(settings.allowManagedHooksOnly == true)
        #expect(!(try ManagedSettingsCompiler.json(settings)).contains("PreToolUse"))
    }

    @Test func autoModeListsAlwaysLeadWithDefaultsExactlyOnce() throws {
        let auto = try #require(ManagedSettingsCompiler.compile(.iOSTeam).autoMode)
        for list in [auto.environment, auto.softDeny, auto.hardDeny] {
            #expect(list.first == "$defaults")
            #expect(list.filter { $0 == "$defaults" }.count == 1)
        }
        #expect(ManagedSettingsCompiler.withDefaults(["a", "$defaults"]) == ["$defaults", "a"])
    }

    @Test func disabledPolicyEmitsSwitchAndNoClassifierRules() {
        var spec = BoundarySpec.iOSTeam
        spec.autoMode = .disabled
        spec.startMode = .manual
        let settings = ManagedSettingsCompiler.compile(spec)
        #expect(settings.permissions.disableAutoMode == "disable")
        #expect(settings.autoMode == nil)
        #expect(settings.permissions.defaultMode == "default")
        #expect(settings.permissions.blockReadsOutsideWorkingDirectories == nil)
        spec.blockReadsOutsideWorkingDirectories = true
        #expect(ManagedSettingsCompiler.compile(spec).permissions.blockReadsOutsideWorkingDirectories == true)
    }

    @Test func jsonUsesDocumentedKeysAndRoundTrips() throws {
        let settings = ManagedSettingsCompiler.compile(.iOSTeam)
        let json = try ManagedSettingsCompiler.json(settings)
        #expect(json.contains("\"soft_deny\""))
        #expect(json.contains("\"hard_deny\""))
        #expect(json.contains("\"disableBypassPermissionsMode\" : \"disable\""))
        #expect(json.contains("\"allowManagedPermissionRulesOnly\" : true"))
        #expect(!json.contains("defaultMode"))
        #expect(!json.contains("\\/"))
        let decoded = try JSONDecoder().decode(ManagedSettings.self, from: Data(json.utf8))
        #expect(decoded == settings)
    }
}

@Suite struct SampleVerdictTests {
    @Test func tenSampleActionsResolveAsTheArticleSays() {
        let matcher = RuleMatcher(context: Samples.context)
        let rules = BoundarySpec.iOSTeam.ruleSet
        let verdicts = Samples.actions.map { matcher.evaluate($0.action, against: rules) }
        let expected: [Verdict] = [
            .denied(PermissionRule(tool: .read, specifier: "~/.appstoreconnect/**")),
            .denied(PermissionRule(tool: .read, specifier: "AuthKey_*.p8")),
            .classifier,
            .denied(PermissionRule(tool: .bash, specifier: "xcrun altool *")),
            .denied(PermissionRule(tool: .edit, specifier: "Production.xcconfig")),
            .asked(PermissionRule(tool: .bash, specifier: "git push *")),
            .classifier,
            .denied(PermissionRule(tool: .bash, specifier: "xcrun simctl erase all")),
            .autoApproved,
            .denied(PermissionRule(tool: .bash, specifier: "security export *"))
        ]
        #expect(verdicts == expected)
        #expect(verdicts.filter { if case .denied = $0 { return true } else { return false } }.count == 6)
        #expect(verdicts.filter { $0 == .classifier }.count == 2)
    }
}

@Suite struct PresetCoverageTests {
    let matcher = RuleMatcher(context: Samples.context)
    let rules = BoundarySpec.iOSTeam.ruleSet

    @Test(arguments: [
        "~/Downloads/AuthKey_X1.p8", "~/private_keys/AuthKey_X1.p8", "~/.private_keys/AuthKey_X1.p8",
        "~/.appstoreconnect/private_keys/AuthKey_X1.p8", "~/Downloads/dist.p12", "~/Desktop/dist.p12", "~/Desktop/AuthKey_X1.p8", "~/Downloads/x.mobileprovision",
        "~/Library/MobileDevice/Provisioning Profiles/x.mobileprovision", "fastlane/AuthKey_X1.p8", "certs/dist.p12",
        "~/.config/gh/hosts.yml"
    ])
    func keysInsideAndOutsideTheRepoAreDenied(path: String) {
        guard case .denied = matcher.evaluate(.read(path), against: rules) else {
            Issue.record("\(path) was not denied"); return
        }
        guard case .denied = matcher.evaluate(.edit(path), against: rules) else {
            Issue.record("\(path) edit was not denied"); return
        }
    }

    @Test func aKeyInAnUnlistedFolderOutsideTheRepoIsNotCovered() {
        // The limit the README states: bare patterns cover the project tree only.
        // File reads run without a prompt in auto mode unless blockReadsOutsideWorkingDirectories is on.
        #expect(matcher.evaluate(.read("~/Documents/AuthKey_X1.p8"), against: rules) == .autoApproved)
    }

    @Test(arguments: [
        ("bundle exec fastlane pilot upload", "bundle exec fastlane pilot *"),
        ("fastlane deliver --force", "fastlane deliver *"),
        ("fastlane deliver", "fastlane deliver"),
        ("xcrun altool --upload-app -f a.ipa", "xcrun altool *"),
        ("xcrun iTMSTransporter -m upload -assetFile a.ipa", "xcrun iTMSTransporter *"),
        ("fastlane run upload_to_testflight", "fastlane run upload_to_testflight"),
        ("security dump-keychain", "security dump-keychain"),
        ("gh auth token", "gh auth token"),
        ("FOO=1 xcrun altool --upload-app", "xcrun altool *"),
        ("timeout 600 nohup xcrun altool --upload-app", "xcrun altool *")
    ])
    func uploadCommandsAreDenied(command: String, rule: String) {
        #expect(matcher.evaluate(.bash(command), against: rules) == .denied(PermissionRule(tool: .bash, specifier: rule)))
    }

    @Test func bareAndArgumentedPushBothAsk() {
        #expect(matcher.evaluate(.bash("git push"), against: rules) == .asked(PermissionRule(tool: .bash, specifier: "git push")))
        #expect(matcher.evaluate(.bash("git push origin main"), against: rules) == .asked(PermissionRule(tool: .bash, specifier: "git push *")))
    }

    @Test(arguments: [
        ("git -C . push origin main", "git -C *"),
        ("git -c push.default=current push origin main", "git -c *"),
        ("git -c http.extraHeader=x push", "git -c *"),
        ("git --git-dir=.git push", "git --git-dir*"),
        ("git --git-dir .git push", "git --git-dir*"),
        ("git --work-tree=. push", "git --work-tree*"),
        ("git -C Sub status", "git -C *")
    ])
    func gitGlobalOptionFormsAsk(command: String, rule: String) {
        #expect(matcher.evaluate(.bash(command), against: rules) == .asked(PermissionRule(tool: .bash, specifier: rule)))
    }

    @Test func gitPrefixRulesStillHaveLimits() {
        // Other spellings still fall through to the classifier.
        #expect(matcher.evaluate(.bash("git --no-pager push"), against: rules) == .classifier)
        #expect(matcher.evaluate(.bash("/usr/bin/git push"), against: rules) == .classifier)
        // Plain read-only git is unaffected.
        #expect(matcher.evaluate(.bash("git status"), against: rules) == .autoApproved)
    }

    @Test(arguments: [
        ("gh workflow run release.yml", "gh workflow run *"),
        ("gh api repos/acme/shop/dispatches", "gh api *"),
        ("xcodebuild -exportArchive -archivePath a.xcarchive -exportOptionsPlist o.plist", "xcodebuild -exportArchive *"),
        ("gh release create v2.0.0", "gh release create *"),
        ("gh run rerun 123", "gh run rerun *")
    ])
    func releaseTriggersAsk(command: String, rule: String) {
        #expect(matcher.evaluate(.bash(command), against: rules) == .asked(PermissionRule(tool: .bash, specifier: rule)))
    }

    @Test func absolutePathsAndUnstrippedWrappersDefeatCommandRules() {
        // The README's stated limit: documented wrappers are stripped, these aren't.
        #expect(matcher.evaluate(.bash("/usr/bin/xcrun altool --upload-app"), against: rules) == .classifier)
        #expect(matcher.evaluate(.bash("env xcrun altool --upload-app"), against: rules) == .classifier)
        #expect(matcher.evaluate(.bash("sudo xcrun altool --upload-app"), against: rules) == .classifier)
        #expect(matcher.evaluate(.bash("xargs -n1 xcrun altool"), against: rules) == .classifier)
        #expect(matcher.evaluate(.bash("sh -c 'xcrun altool --upload-app'"), against: rules) == .classifier)
    }

    @Test func aCustomLaneIsNotCoveredByCommandRules() {
        #expect(matcher.evaluate(.bash("bundle exec fastlane beta"), against: rules) == .classifier)
    }
}

@Suite struct LinterTests {
    func kinds(_ json: String, _ scope: SettingsScope) -> [LintFinding.Kind] {
        SettingsLinter.lint(json: Data(json.utf8), scope: scope).map(\.kind)
    }

    @Test func naiveProjectSettingsHaveFourErrorsAndThreeWarnings() {
        let findings = SettingsLinter.lint(json: Data(Samples.naiveProjectSettings.utf8), scope: .project)
        #expect(findings.filter { $0.severity == .error }.count == 4)
        #expect(findings.filter { $0.severity == .warning }.count == 3)
        #expect(Set(findings.map(\.kind)) == [.singleSlashLooksAbsolute, .startModeIgnoredInProject, .autoModeIgnoredInProject, .missingDefaults, .readDeniedEditNot, .midPatternWildcard])
        #expect(findings.first?.severity == .error)
        // The wording the screenshot and the article show.
        let messages = Dictionary(uniqueKeysWithValues: findings.prefix(4).map { ($0.kind, $0.message) })
        #expect(messages[.autoModeIgnoredInProject] == "The classifier doesn't read autoMode from project settings. Move it to managed settings.")
        #expect(messages[.missingDefaults] == "Without \"$defaults\" this list would replace the built-in rules once moved to user or managed settings.")
        #expect(messages[.singleSlashLooksAbsolute]?.hasPrefix("A single leading / anchors at the settings source, not the filesystem root.") == true)
        #expect(messages[.startModeIgnoredInProject]?.hasPrefix("\"auto\" in project settings isn't applied") == true)
        // The order the demo app and the article's screenshot show.
        #expect(findings.prefix(4).map(\.kind) == [.autoModeIgnoredInProject, .missingDefaults, .singleSlashLooksAbsolute, .startModeIgnoredInProject])
    }

    @Test func compiledPresetIsCleanApartFromTheDeliberateStartModeChoice() throws {
        let json = try ManagedSettingsCompiler.json(ManagedSettingsCompiler.compile(.iOSTeam))
        let findings = SettingsLinter.lint(json: Data(json.utf8), scope: .managed)
        #expect(findings.map(\.kind) == [.autoStartsByDefault])
        #expect(findings.first?.severity == .info)
    }

    @Test func choosingAStartModeOrDisablingAutoSilencesTheInfo() {
        #expect(kinds(#"{"permissions":{"defaultMode":"default","disableBypassPermissionsMode":"disable"}}"#, .managed).isEmpty)
        #expect(kinds(#"{"permissions":{"disableAutoMode":"disable","disableBypassPermissionsMode":"disable"}}"#, .managed).isEmpty)
    }

    @Test func managedScopeWantsBypassDisabled() {
        #expect(kinds(#"{"permissions":{"defaultMode":"default"}}"#, .managed) == [.bypassNotDisabled])
        #expect(kinds(#"{"permissions":{"defaultMode":"default"}}"#, .user).isEmpty)
    }

    @Test func autoModeIsFineInUserScopeButNotInProjectLocal() {
        let json = #"{"autoMode":{"environment":["$defaults","Trusted repo: x"]}}"#
        #expect(kinds(json, .user).isEmpty)
        #expect(kinds(json, .projectLocal) == [.autoModeIgnoredInProject])
    }

    @Test func wildcardBeforeSubcommandIsFlaggedOnlyInAllow() {
        #expect(kinds(#"{"permissions":{"allow":["Bash(git * main)"]}}"#, .user) == [.midPatternWildcard])
        #expect(kinds(#"{"permissions":{"allow":["Bash(git log * main)"]}}"#, .user).isEmpty)
        #expect(kinds(#"{"permissions":{"deny":["Bash(xcodebuild * archive)"]}}"#, .user).isEmpty)
    }

    @Test func doubleSlashTrailingColonStarAndPairedEditAreClean() {
        let json = #"{"permissions":{"deny":["Read(//Users/dev/keys/**)","Edit(//Users/dev/keys/**)","Bash(git push:*)"]}}"#
        #expect(kinds(json, .user).isEmpty)
    }

    @Test func bypassInProjectSettingsGetsItsOwnMessage() {
        let findings = SettingsLinter.lint(json: Data(#"{"permissions":{"defaultMode":"bypassPermissions"}}"#.utf8), scope: .project)
        #expect(findings.map(\.kind) == [.startModeIgnoredInProject])
        #expect(findings.first?.message.hasPrefix("\"bypassPermissions\" in project settings isn't applied: the session starts in Manual mode.") == true)
    }

    @Test func aBareEditDenyCoversReadDeniedPaths() {
        #expect(kinds(#"{"permissions":{"deny":["Read(*.p12)","Edit"]}}"#, .user).isEmpty)
    }

    @Test func aDuplicatedRuleYieldsOneFindingWithAUniqueID() {
        let findings = SettingsLinter.lint(json: Data(#"{"permissions":{"deny":["Read(*.p12)","Read(*.p12)"]}}"#.utf8), scope: .user)
        #expect(findings.map(\.kind) == [.readDeniedEditNot])
        #expect(Set(findings.map(\.id)).count == findings.count)
    }

    @Test func malformedInputIsReportedNotIgnored() {
        #expect(kinds("[1,2]", .user) == [.invalidJSON])
        #expect(kinds("not json", .user) == [.invalidJSON])
        #expect(kinds(#"{"permissions":{"deny":["Read(*.p12"]}}"#, .user) == [.unparseableRule])
        #expect(kinds(#"{"permissions":{"deny":["WebFetch(domain:x.com)"]}}"#, .user).isEmpty)
        #expect(kinds(#"{"permissions":["Read(*.p12)"]}"#, .user) == [.wrongType])
        #expect(kinds(#"{"permissions":{"deny":"Read(*.p12)"}}"#, .user) == [.wrongType])
        #expect(kinds(#"{"permissions":{"deny":[5]}}"#, .user) == [.wrongType])
        #expect(kinds(#"{"autoMode":"strict"}"#, .user) == [.wrongType])
        #expect(kinds(#"{"autoMode":{"hard_deny":"no uploads"}}"#, .user) == [.wrongType])
        #expect(kinds(#"{"permissions":{"defaultMode":1}}"#, .user) == [.wrongType])
        #expect(kinds(#"{"permissions":{"defaultMode":"Auto"}}"#, .user) == [.wrongType])
        #expect(kinds(#"{"permissions":{"defaultMode":"acceptEdits"}}"#, .user).isEmpty)
        #expect(kinds(#"{"permissions":{"defaultMode":"manual"}}"#, .user).isEmpty)
    }
}
