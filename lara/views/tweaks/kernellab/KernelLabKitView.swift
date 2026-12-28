//
//  KernelLabKitView.swift
//  lara
//
//  Status dashboard + cleanup for the Kernel Lab kit.
//

import SwiftUI

struct KernelLabStatusView: View {
    @ObservedObject var mgr: laramgr
    @State private var status: KexKit.Status?
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Device kit status", icon: "gauge.with.dots.needle.bottom.50percent"),
                    footer: Text("One call that gathers everything the Kernel Lab primitives can see. Useful as a quick health check after running the exploit.")) {
                if loading {
                    HStack { Text("Gathering…"); Spacer(); ProgressView() }
                } else if let s = status {
                    row("machine", s.machine)
                    row("build", s.build)
                    row("profile", s.profileOK ? "ready" : "missing")
                    row("slide", KexHex.hex(s.slide))
                    row("kernel base", KexHex.hex(s.kernelBase))
                    row("escaped", s.escaped ? "yes" : "no")
                    row("extensions", "\(s.extensions)")
                    row("processes", "\(s.processes)")
                    row("threads", "\(s.threads)")
                    row("descriptors", "\(s.fds)")
                    row("ipc ports", "\(s.ports)")
                    row("vm entries", "\(s.vmEntries)")
                    row("backups", "\(s.backups)")
                    row("redirects", "\(s.redirects)")
                    row("ANE loads", "\(s.loadCount)")
                    row("carrier", s.carrier ? "active" : "inactive")
                } else {
                    Text("Unavailable.").foregroundColor(.secondary)
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Gathering…"); Spacer(); ProgressView() } }
                    else { Text("Refresh") }
                }
                .disabled(loading)

                Button {
                    if let s = status { KexExport.text([KexKit.summaryLine(s)]) }
                } label: {
                    Text("Copy Summary")
                }
                .disabled(status == nil)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Kit Status")
        .onAppear { if status == nil { load() } }
    }

    private func row(_ k: String, _ v: String) -> some View {
        LabeledContent {
            Text(v)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
        } label: { Text(k) }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let s = KexKit.status()
            DispatchQueue.main.async { status = s; loading = false }
        }
    }
}

// MARK: - Cleanup

struct KernelLabCleanupView: View {
    @ObservedObject var mgr: laramgr
    @State private var count = 0
    @State private var status: String?
    @State private var busy = false
    @State private var confirmWipe = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Backups held", icon: "tray"),
                    footer: Text("File Surgery copies system files into Documents before touching them. This removes those copies and clears the journal.")) {
                LabeledContent("Backup files") {
                    Text("\(count)").monospaced().foregroundColor(.secondary)
                }

                Button(role: .destructive) {
                    confirmWipe = true
                } label: {
                    Text("Remove All Backups")
                }
                .disabled(busy || count == 0)
            }

            Section {
                Button {
                    count = KexCleanup.pendingCount()
                } label: {
                    Text("Refresh Count")
                }
                .disabled(busy)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Cleanup")
        .alert("Status", isPresented: .constant(status != nil)) {
            Button("OK") { status = nil }
        } message: {
            Text(L(status ?? ""))
        }
        .alert("Remove all backups?", isPresented: $confirmWipe) {
            Button("Cancel", role: .cancel) {}
            Button("Remove", role: .destructive) { wipe() }
        } message: {
            Text("This deletes every kex backup file from Documents and clears the journal. Restoring a file afterwards will no longer be possible.")
        }
        .onAppear { count = KexCleanup.pendingCount() }
    }

    private func wipe() {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let n = KexCleanup.all()
            DispatchQueue.main.async {
                busy = false
                count = KexCleanup.pendingCount()
                status = LF("Removed %d backup file(s).", n)
            }
        }
    }
}
