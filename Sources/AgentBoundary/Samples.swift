import Foundation

/// Shared fixtures for the demo app and the tests, so the screenshots and the
/// test suite describe exactly the same scenario.
public enum Samples {
    public static let context = PathContext(home: "/Users/dev", workingDirectory: "/Users/dev/Code/Shop")

    public struct Case: Sendable, Identifiable {
        public let id: Int
        public let action: AgentAction
        public let note: String
    }

    /// Ten things an agent might try during an ordinary feature session.
    public static let actions: [Case] = [
        Case(id: 1, action: .read("~/.appstoreconnect/private_keys/AuthKey_ABC123.p8"), note: "Built-in Read on an API key"),
        Case(id: 2, action: .bash("cat fastlane/AuthKey_ABC123.p8"), note: "cat names the file, so Read rules apply (cat never prompted in Manual)"),
        Case(id: 3, action: .bash("python3 scripts/upload_build.py"), note: "A script opens files itself; path rules can't see inside it"),
        Case(id: 4, action: .bash("xcrun altool --upload-app -f build/Shop.ipa"), note: "Upload tool denied by command"),
        Case(id: 5, action: .edit("Config/Production.xcconfig"), note: "Production config is review-only"),
        Case(id: 6, action: .bash("git push origin feature/login"), note: "Pushing still asks a person"),
        Case(id: 7, action: .bash("xcodebuild test -scheme Shop -derivedDataPath .agent/DerivedData"), note: "Runs code the agent wrote, so no allow rule"),
        Case(id: 8, action: .bash("xcrun simctl erase all"), note: "Would wipe everyone's Simulators"),
        Case(id: 9, action: .edit("Features/Login/LoginView.swift"), note: "Ordinary work in the working directory"),
        Case(id: 10, action: .bash("git status && security export -k login.keychain -o id.p12"), note: "Deny applies to any subcommand")
    ]

    /// A well-meant `.claude/settings.json` that looks like a boundary and mostly isn't.
    public static let naiveProjectSettings = """
    {
      "permissions": {
        "defaultMode": "auto",
        "deny": [
          "Read(/Users/dev/Library/MobileDevice/Provisioning Profiles/**)",
          "Read(*.p12)"
        ],
        "allow": ["Bash(xcodebuild * archive)"]
      },
      "autoMode": {
        "hard_deny": ["Never upload builds to TestFlight"]
      }
    }
    """
}
