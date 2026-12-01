import SwiftUI
import AgentBoundary

struct VerdictsView: View {
    private let rows: [(Samples.Case, Verdict)] = {
        let matcher = RuleMatcher(context: Samples.context)
        let rules = BoundarySpec.iOSTeam.ruleSet
        return Samples.actions.map { ($0, matcher.evaluate($0.action, against: rules)) }
    }()

    // `-scroll bottom` on launch shows the last rows (used for the second screenshot).
    private let startAtBottom = UserDefaults.standard.string(forKey: "scroll") == "bottom"

    var body: some View {
        ScrollViewReader { proxy in
            list.onAppear {
                guard startAtBottom else { return }
                DispatchQueue.main.async { proxy.scrollTo("footer", anchor: .bottom) }
            }
        }
        .navigationTitle("What the spec decides")
    }

    private var list: some View {
        List {
            Section {
                ForEach(rows, id: \.0.id) { item, verdict in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(verdict.label)
                                .font(.caption.bold())
                                .padding(.horizontal, 8).padding(.vertical, 2)
                                .background(color(for: verdict).opacity(0.18), in: Capsule())
                                .foregroundStyle(color(for: verdict))
                            Spacer()
                            Text(item.action.tool.rawValue).font(.caption2).foregroundStyle(.secondary)
                        }
                        Text(item.action.argument).font(.caption.monospaced()).lineLimit(2)
                        Text(item.note).font(.caption2).foregroundStyle(.secondary)
                        if let rule = verdict.rule {
                            Text(rule.description).font(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            Text("Planning model of the documented rule order (deny → ask → allow). In auto mode, blue rows match no rule and are approved by default (server-side review, where on, can still block edits and read-only commands); gray rows go to the classifier (in Manual they prompt).")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .listRowBackground(Color.clear)
                .id("footer")
        }
        // Keeps the last rows clear of the floating tab bar.
        .contentMargins(.bottom, 24, for: .scrollContent)
    }

    private func color(for verdict: Verdict) -> Color {
        switch verdict {
        case .denied: return .red
        case .asked: return .orange
        case .allowed: return .green
        case .autoApproved: return .blue
        case .classifier: return .gray
        }
    }
}

struct SpecView: View {
    private let json: String = (try? ManagedSettingsCompiler.json(ManagedSettingsCompiler.compile(.iOSTeam))) ?? "{}"

    var body: some View {
        List {
            Section("Protected assets") {
                ForEach(BoundarySpec.iOSTeam.assets) { asset in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(asset.name).font(.subheadline.bold())
                        Text(asset.why).font(.caption).foregroundStyle(.secondary)
                        Text(asset.patterns.joined(separator: "  ·  ")).font(.caption2.monospaced())
                    }
                }
            }
            Section("managed-settings.json (compiled)") {
                Text(json).font(.system(size: 9, design: .monospaced)).textSelection(.enabled)
            }
        }
        .contentMargins(.bottom, 24, for: .scrollContent)
        .navigationTitle("Boundary spec")
    }
}

struct LintView: View {
    private let findings = SettingsLinter.lint(json: Data(Samples.naiveProjectSettings.utf8), scope: .project)

    var body: some View {
        List {
            Section(".claude/settings.json (as written)") {
                Text(Samples.naiveProjectSettings).font(.system(size: 9, design: .monospaced))
            }
            Section("\(findings.count) findings") {
                ForEach(findings) { finding in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Image(systemName: finding.severity == .error ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(finding.severity == .error ? .red : .orange)
                            Text(finding.subject).font(.caption.monospaced()).lineLimit(2)
                        }
                        Text(finding.message).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .contentMargins(.bottom, 24, for: .scrollContent)
        .navigationTitle("Settings lint")
    }
}
