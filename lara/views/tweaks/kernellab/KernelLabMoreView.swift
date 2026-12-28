//
//  KernelLabMoreView.swift
//  lara
//
//  UI for the higher-level Kernel Lab features: capability report, app
//  scanner, redirect manager and one-tap presets.
//

import SwiftUI

// MARK: - Capability report

struct KernelLabCapabilityView: View {
    @ObservedObject var mgr: laramgr
    @State private var lines: [String] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Current capabilities", icon: "checkmark.shield"),
                    footer: Text("What this process is allowed to do right now, read straight from the kernel objects the exploit already resolved.")) {
                if loading {
                    HStack { Text("Reading…"); Spacer(); ProgressView() }
                } else {
                    ForEach(lines, id: \.self) { l in
                        Text(l)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Reading…"); Spacer(); ProgressView() } }
                    else { Text("Refresh") }
                }
                .disabled(loading)

                Button {
                    UIPasteboard.general.string = lines.joined(separator: "\n")
                } label: {
                    Text("Copy Report")
                }
                .disabled(lines.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Capabilities")
        .onAppear { load() }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexCapability.lines()
            DispatchQueue.main.async { lines = out; loading = false }
        }
    }
}

// MARK: - App bundle scanner

struct KernelLabAppsView: View {
    @ObservedObject var mgr: laramgr
    @State private var apps: [KexApp] = []
    @State private var loading = false
    @State private var onlyEncrypted = false

    private var filtered: [KexApp] {
        onlyEncrypted ? apps.filter { $0.encrypted } : apps
    }

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Installed apps", icon: "square grid.3x3"),
                    footer: Text("Every app bundle on the device with its FairPlay encryption state. Encrypted binaries can be decrypted with the existing App Decrypt path.")) {
                Toggle("Only encrypted", isOn: $onlyEncrypted)

                if loading {
                    HStack { Text("Scanning…"); Spacer(); ProgressView() }
                } else if filtered.isEmpty {
                    Text("No apps found.").foregroundColor(.secondary)
                } else {
                    ForEach(filtered) { a in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(a.displayName)
                                    .font(.system(.body, design: .monospaced))
                                    .lineLimit(1)
                                Spacer()
                                if a.encrypted {
                                    Text("encrypted")
                                        .font(.caption2)
                                        .foregroundColor(.orange)
                                }
                            }
                            Text(a.bundleID)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Scanning…"); Spacer(); ProgressView() } }
                    else { Text("Rescan") }
                }
                .disabled(loading)

                HStack {
                    Text("Apps")
                    Spacer()
                    Text("\(apps.count)").monospaced().foregroundColor(.secondary)
                }
                HStack {
                    Text("Encrypted")
                    Spacer()
                    Text("\(apps.filter { $0.encrypted }.count)").monospaced().foregroundColor(.secondary)
                }
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("App Scanner")
        .onAppear { if apps.isEmpty { load() } }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexApps.list()
            DispatchQueue.main.async { apps = out; loading = false }
        }
    }
}

// MARK: - Redirect manager

struct KernelLabRedirectView: View {
    @ObservedObject var mgr: laramgr
    @State private var list: [KexRedirect] = []
    @State private var to: String = ""
    @State private var from: String = ""
    @State private var status: String?
    @State private var busy = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "New redirect", icon: "arrow.triangle.2.circlepath"),
                    footer: Text("Points one path at another through the kernel vnode v_data. The kernel side is per-process and does not survive a reboot; the list here does, so you can re-apply it.")) {
                TextField("/target/path", text: $to)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
                TextField("/replacement/path", text: $from)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))

                Button {
                    add()
                } label: {
                    Text("Add Redirect")
                }
                .disabled(to.isEmpty || from.isEmpty || busy)
            }

            Section(header: HeaderLabel(text: "Saved redirects", icon: "list.number")) {
                if list.isEmpty {
                    Text("No redirects saved.").foregroundColor(.secondary)
                } else {
                    ForEach(list) { r in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(r.to)
                                .font(.system(.caption, design: .monospaced))
                                .lineLimit(1)
                            Text("→ " + r.from)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                        .swipeActions {
                            Button(role: .destructive) {
                                KexRedirectStore.remove(r.id)
                                list = KexRedirectStore.load()
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                        }
                    }
                }
            }

            Section {
                Button {
                    applyAll()
                } label: {
                    if busy { HStack { Text("Applying…"); Spacer(); ProgressView() } }
                    else { Text("Apply All Enabled") }
                }
                .disabled(busy || list.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "play.circle")
            }
        }
        .navigationTitle("Redirects")
        .alert("Status", isPresented: .constant(status != nil)) {
            Button("OK") { status = nil }
        } message: {
            Text(L(status ?? ""))
        }
        .onAppear { list = KexRedirectStore.load() }
    }

    private func add() {
        let r = KexRedirectStore.add(to: to, from: from)
        status = r.message
        list = KexRedirectStore.load()
        to = ""
        from = ""
    }

    private func applyAll() {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let res = KexRedirectStore.applyAll()
            DispatchQueue.main.async {
                busy = false
                status = LF("Applied %d redirect(s), %d failed.", res.ok, res.fail)
            }
        }
    }
}

// MARK: - One-tap presets

struct KernelLabPresetsView: View {
    @ObservedObject var mgr: laramgr
    @State private var status: String?
    @State private var busy = false
    @State private var confirmPreset: KexPreset?

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Presets", icon: "wand.and.rays"),
                    footer: Text("Bundles of file operations you can apply in one tap. Each one resprings at the end where it matters.")) {
                ForEach(KexPresets.all) { p in
                    Button {
                        confirmPreset = p
                    } label: {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Image(systemName: p.icon).foregroundColor(.accentColor)
                                Text(L(p.name)).fontWeight(.medium)
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            Text(L(p.desc))
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                    .foregroundColor(.primary)
                    .disabled(busy)
                }
            }
        }
        .navigationTitle("Presets")
        .alert("Status", isPresented: .constant(status != nil)) {
            Button("OK") { status = nil }
        } message: {
            Text(L(status ?? ""))
        }
        .alert(item: $confirmPreset) { p in
            Alert(title: Text(L(p.name)),
                  message: Text(L(p.desc) + "\n\n" + L("Apply now? Your device may need a respring afterwards.")),
                  primaryButton: .destructive(Text(L("Apply"))) { run(p) },
                  secondaryButton: .cancel(Text(L("Cancel"))))
        }
    }

    private func run(_ p: KexPreset) {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let res = KexPresets.run(p, mgr: mgr)
            DispatchQueue.main.async {
                busy = false
                status = LF("Applied %d step(s), %d failed. Respring to see changes.", res.ok, res.fail)
            }
        }
    }
}

extension KexPreset: Identifiable {}
