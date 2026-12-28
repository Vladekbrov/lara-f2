//
//  KernelLabView.swift
//  lara
//
//  "Kernel Lab" — a hub for the new data-only kernel primitives and the
//  features built on top of them.
//

import SwiftUI

struct KernelLabView: View {
    @ObservedObject var mgr: laramgr

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Kernel Lab", icon: "atom"),
                    footer: Text("New primitives built on the existing data-only kernel R/W. Nothing here writes to read-only memory, executes kernel code, or installs persistence.")) {
                NavigationLink("Kernel State", destination: KernelStateView(mgr: mgr))
                NavigationLink("Process Inspector", destination: ProcessInspectorView(mgr: mgr))
                NavigationLink("Sandbox Extensions", destination: SandboxExtensionsView(mgr: mgr))
                NavigationLink("Memory Reader", destination: MemoryReaderView(mgr: mgr))
                NavigationLink("Kernel Scanner", destination: KernelScannerView(mgr: mgr))
            }

            Section(header: HeaderLabel(text: "Filesystem", icon: "folder"),
                    footer: Text("Inspect and repair files through the kernel namecache and APFS.")) {
                NavigationLink("File Inspector", destination: FileInspectorView(mgr: mgr))
                NavigationLink("Permission Surgeon", destination: PermissionSurgeonView(mgr: mgr))
                NavigationLink("Ghost Finder", destination: GhostFinderView(mgr: mgr))
                NavigationLink("Ownership Auditor", destination: OwnershipAuditorView(mgr: mgr))
            }

            Section(header: HeaderLabel(text: "Tweaks", icon: "slider.horizontal.3"),
                    footer: Text("Things that change observable device behaviour, not just inspect it.")) {
                NavigationLink("Dashboard", destination: KernelLabDashboardView(mgr: mgr))
                NavigationLink("Presets", destination: KernelLabPresetsView(mgr: mgr))
                NavigationLink("File Surgery", destination: KernelLabFileSurgeryView(mgr: mgr))
                NavigationLink("Gestalt Writer", destination: KernelLabGestaltView(mgr: mgr))
                NavigationLink("Redirects", destination: KernelLabRedirectView(mgr: mgr))
            }

            Section(header: HeaderLabel(text: "Reports", icon: "doc.text.magnifyingglass"),
                    footer: Text("Readable summaries of what the kernel currently allows.")) {
                NavigationLink("Capabilities", destination: KernelLabCapabilityView(mgr: mgr))
                NavigationLink("App Scanner", destination: KernelLabAppsView(mgr: mgr))
            }

            Section(header: HeaderLabel(text: "Deep Kernel", icon: "cpu"),
                    footer: Text("Lower-level views into the structures the exploit itself walks.")) {
                NavigationLink("VM Map", destination: KernelLabVMView(mgr: mgr))
                NavigationLink("Descriptors", destination: KernelLabFDView(mgr: mgr))
                NavigationLink("IPC Ports", destination: KernelLabIPCView(mgr: mgr))
                NavigationLink("Kernel Strings", destination: KernelLabStringsView(mgr: mgr))
            }

            Section(header: HeaderLabel(text: "Utilities", icon: "wrench.and.screwdriver"),
                    footer: Text("Small tools that are useful on their own.")) {
                NavigationLink("Kit Status", destination: KernelLabStatusView(mgr: mgr))
                NavigationLink("Symbol Browser", destination: SymbolBrowserView(mgr: mgr))
                NavigationLink("Task Analyzer", destination: TaskAnalyzerView(mgr: mgr))
                NavigationLink("Cleanup", destination: KernelLabCleanupView(mgr: mgr))
            }
        }
        .navigationTitle("Kernel Lab")
        .onAppear { Kex.bootstrap() }
    }
}

// MARK: - Kernel state

struct KernelStateView: View {
    @ObservedObject var mgr: laramgr
    @State private var lines: [String] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Live kernel state", icon: "cpu"),
                    footer: Text("Read directly from the kernel through the libkrw backend. Refresh to re-resolve.")) {
                if loading {
                    HStack { Text("Reading…"); Spacer(); ProgressView() }
                } else {
                    ForEach(lines, id: \.self) { line in
                        Text(line)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }

            Section {
                Button {
                    refresh()
                } label: {
                    if loading { HStack { Text("Refreshing…"); Spacer(); ProgressView() } }
                    else { Text("Refresh State") }
                }
                .disabled(loading)

                Button {
                    UIPasteboard.general.string = lines.joined(separator: "\n")
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                } label: {
                    Text("Copy To Clipboard")
                }
                .disabled(lines.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Kernel State")
        .onAppear { refresh() }
    }

    private func refresh() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexReport.kernelState()
            DispatchQueue.main.async {
                lines = out
                loading = false
            }
        }
    }
}

// MARK: - Process inspector

struct ProcessInspectorView: View {
    @ObservedObject var mgr: laramgr
    @State private var filter: String = ""
    @State private var procs: [KexProc] = []
    @State private var loading = false
    @State private var selected: KexProc?

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Processes", icon: "list.bullet.rectangle"),
                    footer: Text("Walked from the kernel allproc list. Filter by exact process name (case sensitive).")) {
                HStack {
                    TextField("e.g. SpringBoard", text: $filter)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                    Button {
                        load()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(loading)
                }

                if loading {
                    HStack { Text("Walking…"); Spacer(); ProgressView() }
                } else if procs.isEmpty {
                    Text("No processes. Tap the reload button.")
                        .foregroundColor(.secondary)
                } else {
                    ForEach(procs) { p in
                        Button {
                            selected = p
                        } label: {
                            HStack {
                                Text(p.name.isEmpty ? "(unknown)" : p.name)
                                    .font(.system(.body, design: .monospaced))
                                Spacer()
                                Text("\(p.pid)")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                    .monospaced()
                            }
                        }
                        .foregroundColor(.primary)
                    }
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Refreshing…"); Spacer(); ProgressView() } }
                    else { Text("Refresh List") }
                }
                .disabled(loading)

                Button {
                    let text = procs.map { "\($0.pid)\t\($0.uid)\t\($0.name)" }.joined(separator: "\n")
                    UIPasteboard.general.string = text
                } label: {
                    Text("Copy As TSV")
                }
                .disabled(procs.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Process Inspector")
        .sheet(item: $selected) { p in
            ProcessDetailView(proc: p)
        }
        .onAppear { if procs.isEmpty { load() } }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let f = filter.trimmingCharacters(in: .whitespaces)
            let out = Kex.processes(filter: f.isEmpty ? nil : f)
            DispatchQueue.main.async {
                procs = out
                loading = false
            }
        }
    }
}

struct ProcessDetailView: View {
    let proc: KexProc
    @Environment(\.dismiss) private var dismiss
    @State private var info: KexTaskInfo?
    @State private var threadCount = 0

    var body: some View {
        NavigationStack {
            List {
                Section(header: HeaderLabel(text: "Identity", icon: "person.crop.circle")) {
                    row("name", proc.name.isEmpty ? "(unknown)" : proc.name)
                    row("proc", String(format: "0x%llx", proc.proc))
                    row("task", String(format: "0x%llx", proc.task))
                    row("pid", "\(proc.pid)")
                    row("uid", "\(proc.uid)")
                    row("gid", "\(proc.gid)")
                    row("p_flag", String(format: "0x%x", proc.pflag))
                    row("sandboxed", Kex.isSandboxed(proc.proc) ? "yes" : "no")
                }

                Section(header: HeaderLabel(text: "Task", icon: "cpu")) {
                    if let t = info {
                        row("threads", "\(t.threads)")
                        row("vm_map", String(format: "0x%llx", t.vmMap))
                        row("pmap", String(format: "0x%llx", t.pmap))
                        row("ipc_space", String(format: "0x%llx", t.itkSpace))
                        row("exc_guard", String(format: "0x%x", t.excGuard))
                    } else {
                        Text("Task info unavailable.")
                            .foregroundColor(.secondary)
                    }
                }
            }
            .navigationTitle(proc.name.isEmpty ? "Process" : proc.name)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .onAppear {
                DispatchQueue.global(qos: .userInitiated).async {
                    let t = Kex.taskInfo(proc.task)
                    let th = Kex.threads(of: proc.task, max: 1024)
                    DispatchQueue.main.async {
                        info = t
                        threadCount = th.count
                    }
                }
            }
        }
    }

    private func row(_ k: String, _ v: String) -> some View {
        LabeledContent {
            Text(v)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
        } label: {
            Text(k)
        }
    }
}

// MARK: - Sandbox extensions

struct SandboxExtensionsView: View {
    @ObservedObject var mgr: laramgr
    @State private var exts: [KexExtension] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Escaped", icon: "lock.open"),
                    footer: Text("Tests whether the sandbox escape is active by trying to create a file at /. This is the same check lara uses internally.")) {
                LabeledContent("Status") {
                    Text(KexSandbox.isEscaped() ? "Escaped" : "Not escaped")
                        .foregroundColor(KexSandbox.isEscaped() ? .green : .secondary)
                }
                LabeledContent("Extensions", value: "\(exts.count)")
                ForEach(KexSandbox.bucketSummary(), id: \.bucket) { b in
                    LabeledContent("Bucket \(b.bucket)") {
                        Text("\(b.count)")
                            .monospaced()
                            .foregroundColor(.secondary)
                    }
                }
            }

            Section(header: HeaderLabel(text: "Extensions", icon: "puzzlepiece.extension"),
                    footer: Text("Every sandbox extension this process holds, read straight out of the kernel ext_set. Read-only.")) {
                if loading {
                    HStack { Text("Reading…"); Spacer(); ProgressView() }
                } else if exts.isEmpty {
                    Text("No extensions found.")
                        .foregroundColor(.secondary)
                } else {
                    ForEach(exts) { e in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(e.cls.isEmpty ? "(unknown)" : e.cls)
                                .font(.system(.caption, design: .monospaced))
                                .fontWeight(.semibold)
                            Text(e.path.isEmpty ? "(no path)" : e.path)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                                .lineLimit(2)
                            Text("bucket \(e.bucket) · len \(e.len) · handle 0x\(String(e.handle, radix: 16))")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Refreshing…"); Spacer(); ProgressView() } }
                    else { Text("Refresh") }
                }
                .disabled(loading)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Sandbox Extensions")
        .onAppear { if exts.isEmpty { load() } }
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = Kex.extensions()
            DispatchQueue.main.async {
                exts = out
                loading = false
            }
        }
    }
}

// MARK: - Memory reader

struct MemoryReaderView: View {
    @ObservedObject var mgr: laramgr
    @State private var address: String = ""
    @State private var length: String = "256"
    @State private var output: String = ""
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Address", icon: "mappin.and.ellipse"),
                    footer: Text("Read kernel memory through the libkrw backend and print a hexdump. Addresses must be mapped; unmapped reads fail safely.")) {
                HStack {
                    Text("0x")
                    TextField("fffffff0…", text: $address)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                }
                HStack {
                    Text("Bytes")
                    TextField("256", text: $length)
                        .keyboardType(.numberPad)
                        .font(.system(.body, design: .monospaced))
                }
            }

            Section {
                Button {
                    read()
                } label: {
                    if loading { HStack { Text("Reading…"); Spacer(); ProgressView() } }
                    else { Text("Read Memory") }
                }
                .disabled(loading || address.trimmingCharacters(in: .whitespaces).isEmpty)

                Button {
                    UIPasteboard.general.string = output
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                } label: {
                    Text("Copy Hexdump")
                }
                .disabled(output.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }

            if !output.isEmpty {
                Section(header: HeaderLabel(text: "Output", icon: "terminal")) {
                    ScrollView {
                        Text(output)
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 320)
                }
            }
        }
        .navigationTitle("Memory Reader")
    }

    private func read() {
        var s = address.trimmingCharacters(in: .whitespaces).lowercased()
        if s.hasPrefix("0x") { s.removeFirst(2) }
        guard let addr = UInt64(s, radix: 16), addr != 0 else {
            output = "Invalid address."
            return
        }
        let len = Int(length) ?? 256
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            var out = ""
            guard let buf = kx_kread_alloc(addr, UInt(len), nil) else {
                DispatchQueue.main.async { output = "Read failed at 0x\(String(addr, radix: 16))."; loading = false }
                return
            }
            let bytes = UnsafeBufferPointer(start: buf, count: len)
            var i = 0
            while i < len {
                let end = min(i + 16, len)
                var hex = ""
                for j in i..<end { hex += String(format: "%02x ", bytes[j]) }
                while hex.count < 3 * 16 { hex += "   " }
                var ascii = ""
                for j in i..<end {
                    let c = bytes[j]
                    ascii.append(Character(UnicodeScalar((c >= 0x20 && c < 0x7f) ? Int(c) : 0x2E)))
                }
                out += String(format: "0x%016llx  %@ |%@|\n", addr + UInt64(i), hex, ascii)
                i = end
            }
            kx_free(buf)
            DispatchQueue.main.async { output = out; loading = false }
        }
    }
}

// MARK: - Kernel scanner

struct KernelScannerView: View {
    @ObservedObject var mgr: laramgr
    @State private var start: String = ""
    @State private var length: String = "65536"
    @State private var pattern: String = ""
    @State private var mode: ScanMode = .qword
    @State private var hits: [UInt64] = []
    @State private var loading = false

    enum ScanMode: String, CaseIterable, Identifiable {
        case qword = "Qword value"
        case string = "ASCII string"
        var id: String { rawValue }
    }

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Scan range", icon: "ant"),
                    footer: Text("Scan a kernel address range for a value. Start with a small length; large scans burn ANE model loads.")) {
                HStack {
                    Text("Start 0x")
                    TextField("fffffff0…", text: $start)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                }
                HStack {
                    Text("Length")
                    TextField("65536", text: $length)
                        .keyboardType(.numberPad)
                        .font(.system(.body, design: .monospaced))
                }
                Picker("Mode", selection: $mode) {
                    ForEach(ScanMode.allCases) { m in
                        Text(m.rawValue).tag(m)
                    }
                }
                .pickerStyle(.menu)
                if mode == .qword {
                    HStack {
                        Text("Value 0x")
                        TextField("4141414141414141", text: $pattern)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.system(.body, design: .monospaced))
                    }
                } else {
                    HStack {
                        Text("String")
                        TextField("com.apple", text: $pattern)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.system(.body, design: .monospaced))
                    }
                }
            }

            Section {
                Button {
                    scan()
                } label: {
                    if loading { HStack { Text("Scanning…"); Spacer(); ProgressView() } }
                    else { Text("Scan") }
                }
                .disabled(loading)

                Button {
                    UIPasteboard.general.string = hits.map { String(format: "0x%llx", $0) }.joined(separator: "\n")
                } label: {
                    Text("Copy Hits")
                }
                .disabled(hits.isEmpty)
            } header: {
                HeaderLabel(text: "Results", icon: "number")
            }

            if !hits.isEmpty {
                Section(header: HeaderLabel(text: "\(hits.count) hit(s)", icon: "magnifyingglass")) {
                    ForEach(hits, id: \.self) { h in
                        Text(String(format: "0x%llx", h))
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }
        }
        .navigationTitle("Kernel Scanner")
    }

    private func scan() {
        var s = start.trimmingCharacters(in: .whitespaces).lowercased()
        if s.hasPrefix("0x") { s.removeFirst(2) }
        guard let base = UInt64(s, radix: 16), base != 0 else {
            hits = []; return
        }
        let len = Int(length) ?? 65536
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            var out: [UInt64] = []
            if mode == .qword {
                var p = pattern.trimmingCharacters(in: .whitespaces).lowercased()
                if p.hasPrefix("0x") { p.removeFirst(2) }
                if let v = UInt64(p, radix: 16) {
                    out = Kex.scanQword(base, len, v)
                }
            } else {
                out = Kex.scanString(base, len, pattern)
            }
            DispatchQueue.main.async { hits = out; loading = false }
        }
    }
}

// MARK: - File inspector

struct FileInspectorView: View {
    @ObservedObject var mgr: laramgr
    @State private var path: String = "/System/Library/CoreServices/SpringBoard.app"
    @State private var stat: KexFileStat?

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Path", icon: "path"),
                    footer: Text("Resolve a path through the kernel vnode and APFS fsnode. Shows what the kernel thinks, not just what stat() says.")) {
                TextField("/System/…", text: $path)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
            }

            Section {
                Button("Inspect") {
                    stat = KexForensics.stat(path)
                }
                .disabled(path.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "magnifyingglass")
            }

            if let s = stat {
                Section(header: HeaderLabel(text: "Result", icon: "info.circle")) {
                    row("exists", s.exists ? "yes" : "no")
                    row("type", s.isDir ? "directory" : "file")
                    row("name", s.name)
                    row("uid", "\(s.uid)")
                    row("gid", "\(s.gid)")
                    row("mode", String(format: "0%o", s.mode))
                    row("size", s.size >= 0 ? "\(s.size) bytes" : "unknown")
                    row("hidden", s.hidden ? "yes" : "no")
                }
            }
        }
        .navigationTitle("File Inspector")
    }

    private func row(_ k: String, _ v: String) -> some View {
        LabeledContent {
            Text(v)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
        } label: { Text(k) }
    }
}

// MARK: - Permission surgeon

struct PermissionSurgeonView: View {
    @ObservedObject var mgr: laramgr
    @State private var path: String = ""
    @State private var uid: String = "0"
    @State private var gid: String = "0"
    @State private var modeStr: String = "0755"
    @State private var status: String?
    @State private var backup: (uid: UInt32, gid: UInt32, mode: UInt16)?

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Target", icon: "target"),
                    footer: Text("Change ownership and mode through the APFS fsnode. Every change is verified with stat() afterwards.")) {
                TextField("/path/to/file", text: $path)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
            }

            Section(header: HeaderLabel(text: "New values", icon: "slider.horizontal.3")) {
                HStack { Text("UID"); Spacer(); TextField("0", text: $uid)
                    .keyboardType(.numberPad).font(.system(.body, design: .monospaced))
                        .multilineTextAlignment(.trailing).frame(width: 90) }
                HStack { Text("GID"); Spacer(); TextField("0", text: $gid)
                    .keyboardType(.numberPad).font(.system(.body, design: .monospaced))
                        .multilineTextAlignment(.trailing).frame(width: 90) }
                HStack { Text("Mode (octal)"); Spacer(); TextField("0755", text: $modeStr)
                    .font(.system(.body, design: .monospaced))
                        .multilineTextAlignment(.trailing).frame(width: 90) }
            }

            Section {
                Button {
                    captureBackup()
                } label: {
                    Text("Capture Current")
                }
                .disabled(path.isEmpty)

                Button {
                    apply()
                } label: {
                    Text("Apply Changes")
                }
                .disabled(path.isEmpty)

                Button(role: .destructive) {
                    restore()
                } label: {
                    Text("Restore Captured")
                }
                .disabled(backup == nil || path.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "wrench.and.screwdriver")
            }
        }
        .navigationTitle("Permission Surgeon")
        .alert("Status", isPresented: .constant(status != nil)) {
            Button("OK") { status = nil }
        } message: {
            Text(L(status ?? ""))
        }
    }

    private func captureBackup() {
        let s = KexForensics.stat(path)
        backup = (s.uid, s.gid, s.mode)
        status = LF("Captured %@ — uid %d, gid %d, mode 0%o.",
                    (path as NSString).lastPathComponent, s.uid, s.gid, s.mode)
    }

    private func apply() {
        guard let u = UInt32(uid), let g = UInt32(gid) else {
            status = "UID/GID must be numbers."
            return
        }
        var r1 = KexResult.ok()
        if u != 0 || g != 0 { r1 = KexPerms.chown(path, uid: uid_t(u), gid: gid_t(g)) }
        let m = mode_t(strtoul(modeStr, nil, 8))
        let r2 = KexPerms.chmod(path, mode: m)
        if !r2.ok { status = r2.message; return }
        status = r1.ok ? "Changes applied to \(path)." : r1.message
    }

    private func restore() {
        guard let b = backup else { return }
        let r = KexPerms.restore(path, uid: b.uid, gid: b.gid, mode: b.mode)
        status = r.message
    }
}

// MARK: - Ghost finder

struct GhostFinderView: View {
    @ObservedObject var mgr: laramgr
    @State private var path: String = "/private/var/mobile"
    @State private var ghosts: [String] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Directory", icon: "folder"),
                    footer: Text("Compares the kernel namecache listing against what the sandbox lets you see. Entries only the namecache knows about are shown.")) {
                TextField("/private/var/…", text: $path)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Comparing…"); Spacer(); ProgressView() } }
                    else { Text("Find Ghost Entries") }
                }
                .disabled(loading || path.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "ghost")
            }

            if !ghosts.isEmpty {
                Section(header: HeaderLabel(text: "\(ghosts.count) ghost entr(ies)", icon: "eye.slash")) {
                    ForEach(ghosts, id: \.self) { g in
                        Text(g)
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            } else if !loading {
                Section {
                    Text("No ghost entries, or the directory could not be read.")
                        .foregroundColor(.secondary)
                }
            }
        }
        .navigationTitle("Ghost Finder")
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexNamecache.ghostEntries(path)
            DispatchQueue.main.async { ghosts = out; loading = false }
        }
    }
}

// MARK: - Ownership auditor

struct OwnershipAuditorView: View {
    @ObservedObject var mgr: laramgr
    @State private var root: String = "/private/var/mobile/Library"
    @State private var foreign: [KexFileStat] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Root", icon: "folder"),
                    footer: Text("Walk a directory tree and list everything that is not owned by mobile (uid 501). Useful for spotting leftovers from other tools.")) {
                TextField("/private/var/…", text: $root)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Auditing…"); Spacer(); ProgressView() } }
                    else { Text("Audit Ownership") }
                }
                .disabled(loading || root.isEmpty)

                Button {
                    UIPasteboard.general.string = foreign.map { "\($0.uid):\($0.gid)\t\($0.path)" }.joined(separator: "\n")
                } label: {
                    Text("Copy Report")
                }
                .disabled(foreign.isEmpty)
            } header: {
                HeaderLabel(text: "Actions", icon: "checklist")
            }

            if !foreign.isEmpty {
                Section(header: HeaderLabel(text: "\(foreign.count) foreign entr(ies)", icon: "exclamationmark.triangle")) {
                    ForEach(foreign) { f in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(f.path)
                                .font(.system(.caption2, design: .monospaced))
                                .lineLimit(2)
                            Text("uid \(f.uid) · gid \(f.gid) · mode 0\(String(f.mode, radix: 8))")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle("Ownership Auditor")
    }

    private func load() {
        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let out = KexForensics.foreignFiles(root: root)
                .filter { $0.uid != 501 && !$0.isDir }
            DispatchQueue.main.async { foreign = out; loading = false }
        }
    }
}

// MARK: - Symbol browser

struct SymbolBrowserView: View {
    @ObservedObject var mgr: laramgr
    @State private var symbols: [(String, UInt64)] = []

    private static let names = ["allproc", "kernproc", "rootvnode",
                                "ane_helper", "ane_consumer", "ane_immediate_caller",
                                "host_stats_umull_site", "static_kernel_base",
                                "text_exec_base", "kernel_base"]

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Kernel symbols", icon: "sparkles"),
                    footer: Text("Addresses resolved from the signed offsets profile for this exact machine and build.")) {
                ForEach(symbols, id: \.0) { s in
                    LabeledContent {
                        Text(String(format: "0x%llx", s.1))
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                    } label: {
                        Text(s.0).font(.system(.body, design: .monospaced))
                    }
                }
            }

            Section {
                Button("Refresh") { load() }
                Button("Copy All") {
                    UIPasteboard.general.string = symbols.map { "\($0.0) = 0x\(String($0.1, radix: 16))" }
                        .joined(separator: "\n")
                }
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }
        }
        .navigationTitle("Symbol Browser")
        .onAppear { load() }
    }

    private func load() {
        DispatchQueue.global(qos: .userInitiated).async {
            let out = Self.names.map { ($0, Kex.symbol($0)) }
            DispatchQueue.main.async { symbols = out }
        }
    }
}

// MARK: - Task analyzer

struct TaskAnalyzerView: View {
    @ObservedObject var mgr: laramgr
    @State private var address: String = ""
    @State private var info: KexTaskInfo?
    @State private var threadList: [UInt64] = []
    @State private var loading = false

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Task address", icon: "cpu"),
                    footer: Text("Inspect any task by its kernel address. Leave empty to analyze our own task.")) {
                HStack {
                    Text("0x")
                    TextField("optional", text: $address)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                }
            }

            Section {
                Button {
                    load()
                } label: {
                    if loading { HStack { Text("Analyzing…"); Spacer(); ProgressView() } }
                    else { Text("Analyze Task") }
                }
                .disabled(loading)
            } header: {
                HeaderLabel(text: "Actions", icon: "arrow.clockwise")
            }

            if let t = info {
                Section(header: HeaderLabel(text: "Result", icon: "chart.bar")) {
                    row("task", String(format: "0x%llx", t.task))
                    row("threads", "\(t.threads)")
                    row("vm_map", String(format: "0x%llx", t.vmMap))
                    row("pmap", String(format: "0x%llx", t.pmap))
                    row("ipc_space", String(format: "0x%llx", t.itkSpace))
                    row("exc_guard", String(format: "0x%x", t.excGuard))
                }
            }

            if !threadList.isEmpty {
                Section(header: HeaderLabel(text: "\(threadList.count) thread(s)", icon: "line.3.horizontal")) {
                    ForEach(Array(threadList.enumerated()), id: \.offset) { i, t in
                        Text(String(format: "#%02d  0x%llx", i, t))
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }
        }
        .navigationTitle("Task Analyzer")
        .onAppear { if info == nil { load() } }
    }

    private func row(_ k: String, _ v: String) -> some View {
        LabeledContent {
            Text(v).font(.system(.body, design: .monospaced)).textSelection(.enabled)
        } label: { Text(k) }
    }

    private func load() {
        var target = Kex.taskAddr
        var s = address.trimmingCharacters(in: .whitespaces).lowercased()
        if s.hasPrefix("0x") { s.removeFirst(2) }
        if !s.isEmpty, let a = UInt64(s, radix: 16), a != 0 { target = a }

        loading = true
        DispatchQueue.global(qos: .userInitiated).async {
            let t = Kex.taskInfo(target)
            let th = Kex.threads(of: target, max: 256)
            DispatchQueue.main.async {
                info = t
                threadList = th
                loading = false
            }
        }
    }
}

#Preview {
    NavigationStack { KernelLabView(mgr: laramgr.shared) }
}
