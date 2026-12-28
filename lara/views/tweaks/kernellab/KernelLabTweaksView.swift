//
//  KernelLabTweaksView.swift
//  lara
//
//  The "tweak" half of Kernel Lab: things that change observable device
//  behaviour, plus a diagnostics dashboard.
//

import SwiftUI

// MARK: - Dashboard

struct KernelLabDashboardView: View {
    @ObservedObject var mgr: laramgr
    @State private var lines: [String] = []
    @State private var snap: KexSnapshot.Snap?
    @State private var diffLines: [String] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Device & exploit", icon: "info.circle"),
                    footer: Text("Everything the signed profile and the libkrw backend report about this boot.")) {
                if loading {
                    HStack { Text("Loading…"); Spacer(); ProgressView() }
                } else {
                    ForEach(lines, id: \.self) { l in
                        Text(l)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }

            Section(header: HeaderLabel(text: "Live snapshot", icon: "camera.viewfinder"),
                    footer: Text("Take a snapshot, do something, then take another to see what changed.")) {
                if let s = snap {
                    row("extensions", "\(s.extCount)")
                    row("processes", "\(s.procCount)")
                    row("our threads", "\(s.threadCount)")
                    row("escaped", s.escaped ? "yes" : "no")
                    row("taken", DateFormatter.short.string(from: s.timestamp))
                } else {
                    Text("No snapshot yet.").foregroundColor(.secondary)
                }

                Button {
                    takeSnapshot()
                } label: {
                    if loading { HStack { Text("Working…"); Spacer(); ProgressView() } }
                    else { Text("Take Snapshot") }
                }
                .disabled(loading)

                Button {
                    compare()
                } label: {
                    Text("Compare With Previous")
                }
                .disabled(snap == nil || diffLines.isEmpty)
            }

            if !diffLines.isEmpty {
                Section(header: HeaderLabel(text: "Changes", icon: "arrow.left.arrow.right")) {
                    ForEach(diffLines, id: \.self) { d in
                        Text(d)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundColor(.orange)
                    }
                }
            }
        }
        .navigationTitle("Dashboard")
        .onAppear { refresh() }
    }

    private func row(_ k: String, _ v: String) -> some View {
        LabeledContent {
            Text(v).font(.system(.body, design: .monospaced)).textSelection(.enabled)
        } label: { Text(k) }
    }

    private func refresh() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexDiag.summary()
            DispatchQueue.main.async { lines = out; loading = false }
        }
    }

    private func takeSnapshot() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let s = KexSnapshot.take()
            DispatchQueue.main.async {
                if let s { diffLines = [] ; snap = s }
                loading = false
            }
        }
    }

    private func compare() {
        guard let s = snap else { return }
        diffLines = KexSnapshot.diff(s, KexSnapshot.take() ?? s)
    }
}

extension DateFormatter {
    static let short: DateFormatter = {
        let f = DateFormatter()
        f.timeStyle = .medium
        f.dateStyle = .none
        return f
    }()
}

// MARK: - SpringBoard file surgery

struct KernelLabFileSurgeryView: View {
    @ObservedObject var mgr: laramgr
    @State private var applied = Set<String>()
    @State private var status: String?
    @State private var busy = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Apply", icon: "wand.and.stars"),
                    footer: Text("Zeroes or replaces SpringBoard resource files through the VFS path. Files marked as backup are copied into Documents first so they can be restored.")) {
                ForEach(KexSBFiles.catalog) { f in
                Button {
                    toggle(f)
                } label: {
                    HStack {
                        Image(systemName: applied.contains(f.id) ? "checkmark.circle.fill" : "circle")
                            .foregroundColor(applied.contains(f.id) ? .green : .secondary)
                        Text(L(f.name))
                        Spacer()
                        Image(systemName: f.icon)
                            .foregroundColor(.secondary)
                    }
                }
                .foregroundColor(.primary)
                .disabled(busy)
                }
            }

            Section {
                Button {
                    applyAll()
                } label: {
                    if busy { HStack { Text("Applying…"); Spacer(); ProgressView() } }
                    else { Text("Apply Selected") }
                }
                .disabled(busy || applied.isEmpty)

                Button(role: .destructive) {
                    restoreAll()
                } label: {
                    Text("Restore All Backups")
                }
                .disabled(busy || KexJournal.entryCount() == 0)

                HStack {
                    Text("Backups held")
                    Spacer()
                    Text("\(KexJournal.entryCount())")
                        .monospaced()
                        .foregroundColor(.secondary)
                }

                Button {
                    mgr.respring()
                } label: {
                    Text("Respring")
                }
            } header: {
                HeaderLabel(text: "Actions", icon: "wrench.and.screwdriver")
            }
        }
        .navigationTitle("File Surgery")
        .alert("Status", isPresented: .constant(status != nil)) {
            Button("OK") { status = nil }
        } message: {
            Text(L(status ?? ""))
        }
    }

    private func toggle(_ f: KexSBFile) {
        if applied.contains(f.id) { applied.remove(f.id) }
        else { applied.insert(f.id) }
    }

    private func applyAll() {
        busy = true
        let picked = KexSBFiles.catalog.filter { applied.contains($0.id) }
        DispatchQueue.global(qos: .userInitiated).async {
            var ok = 0
            var fail = 0
            for f in picked {
                if f.mode == .backup {
                    let b = KexJournal.backup(f.path)
                    if !b.ok { fail += 1; continue }
                }
                let r = f.path.withCString { p in vfs_zerofile(p) }
                if r == 0 { ok += 1 } else { fail += 1 }
            }
            DispatchQueue.main.async {
                busy = false
                status = LF("Applied %d file(s), %d failed. Respring to see changes.", ok, fail)
            }
        }
    }

    private func restoreAll() {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            var ok = 0, fail = 0
            for e in KexJournal.load() {
                let r = KexJournal.restore(e.path)
                if r.ok { ok += 1 } else { fail += 1 }
            }
            DispatchQueue.main.async {
                busy = false
                status = LF("Restored %d file(s), %d failed.", ok, fail)
            }
        }
    }
}

// MARK: - MobileGestalt quick writer

struct KernelLabGestaltView: View {
    @ObservedObject var mgr: laramgr
    @State private var status: String?
    @State private var busy = false

    private struct Preset: Identifiable {
        let id = UUID()
        let name: String
        let icon: String
        let keys: [(String, Any)]
    }

    private let presets: [Preset] = [
        Preset(name: "Disable Notification Badges", icon: "bell.slash",
               keys: [("SBIconShowsBadgeNumber", false)]),
        Preset(name: "Show Icon Labels", icon: "textformat",
               keys: [("SBIconShowsLabel", true)]),
        Preset(name: "Enable Hovering Apple Pencil", icon: "pencil.and.scribble",
               keys: [("HoveringEffectsEnabled", true)]),
        Preset(name: "Disable Screen Capture Warning", icon: "camera.viewfinder",
               keys: [("SCCaptureWarningDisabled", true)]),
        Preset(name: "Allow Installing iPadOS Apps", icon: "ipad",
               keys: [("SBAllowIPADEXAppOnPhone", true)]),
        Preset(name: "Enable App Store Debug Gesture", icon: "ant",
               keys: [("SBAppStoreDebugGestureEnabled", true)]),
    ]

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Presets", icon: "slider.horizontal.3"),
                    footer: Text("Writes individual keys into the MobileGestalt cache and asks cfprefsd to reload. Reboot for everything to take effect.")) {
                ForEach(presets) { p in
                    Button {
                        apply(p)
                    } label: {
                        HStack {
                            Image(systemName: p.icon).foregroundColor(.secondary)
                            Text(L(p.name))
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                    }
                    .foregroundColor(.primary)
                    .disabled(busy)
                }
            }

            Section {
                Button(role: .destructive) {
                    KexJournal.clear()
                    status = "Cleared all backups."
                } label: {
                    Text("Clear All Backups")
                }
                .disabled(KexJournal.entryCount() == 0)
            } header: {
                HeaderLabel(text: "Maintenance", icon: "trash")
            }
        }
        .navigationTitle("Gestalt Writer")
        .alert("Status", isPresented: .constant(status != nil)) {
            Button("OK") { status = nil }
        } message: {
            Text(L(status ?? ""))
        }
    }

    private func apply(_ p: Preset) {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let r = KexGestalt.writeKeys(p.keys)
            DispatchQueue.main.async {
                busy = false
                status = r.message.isEmpty ? (r.ok ? "Applied." : "Failed.") : r.message
            }
        }
    }
}
