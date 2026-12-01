import SwiftUI
import AgentBoundary

@main
struct DemoApp: App {
    var body: some Scene {
        WindowGroup {
            RootView()
        }
    }
}

enum Screen: String, CaseIterable {
    case verdicts, spec, lint
}

struct RootView: View {
    // `-screen verdicts|spec|lint` on launch selects a tab (used for screenshots).
    @State private var selection: Screen = Screen(rawValue: UserDefaults.standard.string(forKey: "screen") ?? "") ?? .verdicts

    // Screenshot launches hide the floating tab bar so it can't cover content.
    private let tabBar: Visibility = UserDefaults.standard.string(forKey: "screen") == nil ? .automatic : .hidden

    var body: some View {
        TabView(selection: $selection) {
            NavigationStack { VerdictsView().toolbar(tabBar, for: .tabBar) }
                .tabItem { Label("Verdicts", systemImage: "checkmark.shield") }
                .tag(Screen.verdicts)
            NavigationStack { SpecView().toolbar(tabBar, for: .tabBar) }
                .tabItem { Label("Spec", systemImage: "doc.text") }
                .tag(Screen.spec)
            NavigationStack { LintView().toolbar(tabBar, for: .tabBar) }
                .tabItem { Label("Lint", systemImage: "exclamationmark.triangle") }
                .tag(Screen.lint)
        }
    }
}
