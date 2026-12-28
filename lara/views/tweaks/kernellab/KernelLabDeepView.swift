//
//  KernelLabDeepView.swift
//  lara
//
//  UI for the deeper Kernel Lab primitives: vm_map entries, file descriptors,
//  IPC ports and kernel string runs.
//

import SwiftUI

// MARK: - VM map entry browser

struct KernelLabVMView: View {
    @ObservedObject var mgr: laramgr
    @State private var entries: [KexVMEntry] = []
    @State private var loading = false
    @State private var status: String?

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "vm_map entries", icon: "square.grid.3x3.bottom.right"),
                    footer: Text("Our own task's vm_map walked through the kernel. prot/maxprot are the raw bit fields at entry+0x38; patching them is what the VFS overwrite path uses internally.")) {
                if loading {
                    HStack { Text("Walking…"); Spacer(); ProgressView() }
                } else if entries.isEmpty {
                    Text("No entries found.").foregroundColor(.secondary)
                } else {
                    ForEach(entries.prefix(200)) { e in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(String(format: "0x%llx – 0x%llx", e.start, e.end))
                                .font(.system(.caption, design: .monospaced))
                            Text(String(format: "size 0x%llx · prot %u · maxprot %u",
                                        e.size, e.prot, e.maxprot))
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                        .contextMenu {
                            Button("Make Writable") {
                                let r = KexVM.makeWritable(e.addr)
                                status = r.message.isEmpty ? (r.ok ? "Done." : "Failed.") : r.message
                            }
                        }
                    }
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Walking…"); Spacer(); ProgressView() } }
                    else { Text("Refresh Entries") }
                }
                .disabled(loading)

                HStack {
                    Text("Total entries")
                    Spacer()
                    Text("\(entries.count)").monospaced().foregroundColor(.secondary)
                }
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("VM Map")
        .alert("Status", isPresented: .constant(status != nil)) {
            Button("OK") { status = nil }
        } message: {
            Text(L(status ?? ""))
        }
        .onAppear { if entries.isEmpty { load() } }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexVM.entries()
            DispatchQueue.main.async { entries = out; loading = false }
        }
    }
}

// MARK: - File descriptor inspector

struct KernelLabFDView: View {
    @ObservedObject var mgr: laramgr
    @State private var fds: [KexFD] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Open descriptors", icon: "tray.full"),
                    footer: Text("Every file descriptor our process holds, resolved through filedesc → fileproc → fileglob → vnode → v_name.")) {
                if loading {
                    HStack { Text("Walking…"); Spacer(); ProgressView() }
                } else if fds.isEmpty {
                    Text("No descriptors found.").foregroundColor(.secondary)
                } else {
                    ForEach(fds) { f in
                        HStack {
                            Text(String(format: "%3d", f.fd))
                                .font(.system(.body, design: .monospaced))
                                .foregroundColor(.secondary)
                                .frame(width: 36, alignment: .leading)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(f.name.isEmpty ? "(unnamed)" : f.name)
                                    .font(.system(.caption, design: .monospaced))
                                    .lineLimit(1)
                                Text(typeName(f.dType))
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                        }
                    }
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Walking…"); Spacer(); ProgressView() } }
                    else { Text("Refresh") }
                }
                .disabled(loading)

                Button {
                    UIPasteboard.general.string = fds.map { "\($0.fd)\t\($0.name)" }.joined(separator: "\n")
                } label: {
                    Text("Copy As TSV")
                }
                .disabled(fds.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Descriptors")
        .onAppear { if fds.isEmpty { load() } }
    }

    private func typeName(_ t: UInt8) -> String {
        switch t {
        case 1: return L("file")
        case 2: return L("directory")
        case 3: return L("block device")
        case 4: return L("character device")
        case 5: return L("symlink")
        case 8: return L("socket")
        default: return L("unknown")
        }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexFDTable.list()
            DispatchQueue.main.async { fds = out; loading = false }
        }
    }
}

// MARK: - IPC port inspector

struct KernelLabIPCView: View {
    @ObservedObject var mgr: laramgr
    @State private var ports: [KexPort] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "IPC ports", icon: "point.3.connected.trianglepath.dotted"),
                    footer: Text("Our task's mach ipc space table: every port we hold, with its ipc_entry and kobject addresses.")) {
                if loading {
                    HStack { Text("Walking…"); Spacer(); ProgressView() }
                } else if ports.isEmpty {
                    Text("No ports found.").foregroundColor(.secondary)
                } else {
                    ForEach(ports) { p in
                        HStack {
                            Text(String(format: "%5u", p.name))
                                .font(.system(.body, design: .monospaced))
                                .foregroundColor(.secondary)
                                .frame(width: 54, alignment: .leading)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(String(format: "obj  0x%llx", p.object))
                                    .font(.system(.caption2, design: .monospaced))
                                Text(String(format: "kobj 0x%llx", p.kobject))
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                        }
                    }
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Walking…"); Spacer(); ProgressView() } }
                    else { Text("Refresh") }
                }
                .disabled(loading)

                HStack {
                    Text("Ports held")
                    Spacer()
                    Text("\(ports.count)").monospaced().foregroundColor(.secondary)
                }
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("IPC Ports")
        .onAppear { if ports.isEmpty { load() } }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexIPC.ports()
            DispatchQueue.main.async { ports = out; loading = false }
        }
    }
}

// MARK: - Kernel string extractor

struct KernelLabStringsView: View {
    @ObservedObject var mgr: laramgr
    @State private var start: String = ""
    @State private var length: String = "4096"
    @State private var minRun: String = "5"
    @State private var runs: [(UInt64, String)] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Range", icon: "textformat.abc"),
                    footer: Text("Pull printable ASCII runs out of a kernel address range. Handy for reading __cstring data around a known address.")) {
                HStack {
                    Text("Start 0x")
                    TextField("fffffff0…", text: $start)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                }
                HStack {
                    Text("Length")
                    TextField("4096", text: $length)
                        .keyboardType(.numberPad)
                        .font(.system(.body, design: .monospaced))
                }
                HStack {
                    Text("Min run")
                    TextField("5", text: $minRun)
                        .keyboardType(.numberPad)
                        .font(.system(.body, design: .monospaced))
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Extracting…"); Spacer(); ProgressView() } }
                    else { Text("Extract Strings") }
                }
                .disabled(loading)

                Button {
                    UIPasteboard.general.string = runs.map { String(format: "0x%llx  %@", $0.0, $0.1) }.joined(separator: "\n")
                } label: {
                    Text("Copy All")
                }
                .disabled(runs.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }

            if !runs.isEmpty {
                Section(header: HeaderLabel(text: "\(runs.count) run(s)", icon: "text.alignleft")) {
                    ForEach(Array(runs.enumerated()), id: \.offset) { _, r in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(String(format: "0x%llx", r.0))
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                            Text(r.1)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                }
            }
        }
        .navigationTitle("Kernel Strings")
    }

    private func load() {
        var s = start.trimmingCharacters(in: .whitespaces).lowercased()
        if s.hasPrefix("0x") { s.removeFirst(2) }
        guard let base = UInt64(s, radix: 16), base != 0 else { runs = []; return }
        let len = Int(length) ?? 4096
        let minr = Int(minRun) ?? 5
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexStrings.runs(base, len, minRun: minr)
            DispatchQueue.main.async { runs = out; loading = false }
        }
    }
}
