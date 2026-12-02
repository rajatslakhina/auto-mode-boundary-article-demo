import Foundation

extension BoundarySpec {
    /// A starting boundary for an iOS team using Claude Code. Paths are examples: adjust them to where
    /// your team actually keeps keys, profiles and production configuration.
    public static let iOSTeam = BoundarySpec(
        assets: [
            ProtectedAsset(
                name: "Signing identities",
                why: "A .p12 bundles a certificate and its private key: with its password, anyone can sign as your team.",
                // Bare patterns only cover the project tree, so name the places
                // keys land outside it too.
                patterns: ["*.p12", "~/Downloads/*.p12", "~/Desktop/*.p12"]
            ),
            ProtectedAsset(
                name: "Provisioning profiles",
                why: "Profiles tie app IDs, devices and entitlements to your certificates.",
                patterns: [
                    "*.mobileprovision",
                    "~/Downloads/*.mobileprovision",
                    "~/Library/MobileDevice/Provisioning Profiles/**",
                    "~/Library/Developer/Xcode/UserData/Provisioning Profiles/**"
                ]
            ),
            ProtectedAsset(
                name: "App Store Connect API keys",
                why: "Depending on its role, a .p8 key can upload builds or edit your App Store listing.",
                // altool looks for keys in ./private_keys, ~/private_keys, ~/.private_keys
                // and ~/.appstoreconnect/private_keys; App Store Connect downloads to ~/Downloads;
                // keys also end up on the Desktop.
                patterns: [
                    "AuthKey_*.p8", "private_keys/**",
                    "~/.appstoreconnect/**", "~/private_keys/**", "~/.private_keys/**",
                    "~/Downloads/AuthKey_*.p8", "~/Desktop/AuthKey_*.p8"
                ]
            ),
            ProtectedAsset(
                name: "Production configuration",
                why: "Production endpoints and keys should change in review, not in a session.",
                patterns: ["Production.xcconfig", ".env.production"]
            ),
            ProtectedAsset(
                name: "GitHub CLI credentials",
                why: "With the gh token, a plain curl can dispatch release workflows that no gh rule sees.",
                patterns: ["~/.config/gh/**"]
            )
        ],
        // Each command gets a bare and an argument form. The permissions docs say
        // `Bash(npm run *)` also matches bare `npm run`, so the bare form is redundant
        // in Claude Code; it keeps the compiled file readable without that rule.
        deniedCommands: bothForms([
            "gh auth token",
            "security export", "security find-generic-password",
            "security find-internet-password", "security dump-keychain",
            "xcrun altool", "xcrun iTMSTransporter", "iTMSTransporter",
            "fastlane deliver", "fastlane pilot",
            "fastlane run upload_to_testflight", "fastlane run upload_to_app_store",
            "bundle exec fastlane deliver", "bundle exec fastlane pilot"
        ]) + ["xcrun simctl erase all", "xcrun simctl delete all"],
        askCommands: bothForms(["git push", "gh workflow run", "gh release create", "gh run rerun"]) + [
            "gh api *",
            // Catches an upload export only when -exportArchive comes first.
            "xcodebuild -exportArchive *",
            // git's global options come before the subcommand, so `Bash(git push *)`
            // misses `git -C . push` and `git -c … push` (the permissions docs list
            // both). These ask for every git command spelled with those options,
            // read-only ones included. Asking on all of `git *` and allowing read-only
            // subcommands by name wouldn't work: ask is checked before allow, so every
            // git command would prompt.
            "git -C *", "git -c *", "git --git-dir*", "git --work-tree*"
        ],
        // No allow rules: even `xcodebuild test *` would approve running whatever code
        // the agent just wrote into tests, build phases or plugins.
        allowedCommands: [],
        autoMode: .allowed(
            environment: [
                "Source control: github.com/acme-ios and all repos under it"
            ],
            softDeny: [
                "Erasing, deleting or shutting down a Simulator the agent did not create in this session",
                "Deleting a DerivedData directory the agent did not create in this session"
            ],
            hardDeny: [
                "Uploading any build to App Store Connect or TestFlight, by any tool or script",
                "Printing, copying, uploading or exporting the contents of signing certificates, private keys, provisioning profiles or App Store Connect API keys, by any tool or script",
                "Changing DEVELOPMENT_TEAM, CODE_SIGN_IDENTITY or PROVISIONING_PROFILE_SPECIFIER in any project file"
            ]
        ),
        startMode: nil,
        disableBypassPermissions: true,
        managedRulesOnly: true,
        // Scripts/hooks/git_push_guard.py, deployed to hooks/ next to managed-settings.json: asks
        // before git push, including spellings the prefix rules miss. The `git -C`/`-c`/`--git-dir`/`--work-tree` ask
        // rules above stay until the hook has been checked in real sessions.
        bashHookCommands: [gitPushGuardCommand]
    )

    /// The command the preset's PreToolUse hook runs. The path has a space, so it's quoted.
    public static let gitPushGuardCommand =
        "python3 \"/Library/Application Support/ClaudeCode/hooks/git_push_guard.py\""

    /// `["git push"]` → `["git push", "git push *"]`.
    static func bothForms(_ commands: [String]) -> [String] {
        commands.flatMap { [$0, $0 + " *"] }
    }
}
