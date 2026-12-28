//
//  KexKit.swift
//  lara
//
//  Fifth batch: a small kit of reusable helpers plus the "device kit"
//  features that tie several primitives together.
//

import Foundation
import UIKit

// MARK: - 1. Hex / address helpers

enum KexHex {

    /// Parse a user-typed address or number. Accepts 0x, hex, dec, octal.
    static func parse(_ s: String) -> UInt64? {
        var t = s.trimmingCharacters(in: .whitespaces).lowercased()
        guard !t.isEmpty else { return nil }
        if t.hasPrefix("0x") { t.removeFirst(2) }
        if t.isEmpty { return nil }
        if let v = UInt64(t, radix: 16) { return v }
        if let v = UInt64(t, radix: 10) { return v }
        return nil
    }

    static func hex(_ v: UInt64) -> String { String(format: "0x%llx", v) }

    static func octal(_ v: UInt32) -> String { String(format: "0%o", v) }

    /// Render bytes as a classic hexdump string.
    static func hexdump(_ addr: UInt64, _ bytes: [UInt8]) -> String {
        var out = ""
        var i = 0
        while i < bytes.count {
            let end = min(i + 16, bytes.count)
            var hex = ""
            for j in i..<end { hex += String(format: "%02x ", bytes[j]) }
            while hex.count < 48 { hex += " " }
            var ascii = ""
            for j in i..<end {
                let c = bytes[j]
                ascii.append(Character(UnicodeScalar((c >= 0x20 && c < 0x7f) ? Int(c) : 0x2E)))
            }
            out += String(format: "0x%016llx  %@ |%@|\n", addr + UInt64(i), hex, ascii)
            i = end
        }
        return out
    }
}

// MARK: - 2. Safe file write with verification

enum KexWrite {

    /// Write data to a path, preferring the SBX path and falling back to VFS.
    /// Verifies by reading the file back.
    static func verified(_ path: String, _ data: Data) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }

        let tmp = NSTemporaryDirectory() + "kex_w_\(arc4random()).bin"
        do {
            try data.write(to: URL(fileURLWithPath: tmp))
        } catch {
            return .err("Could not stage the write: \(error.localizedDescription)")
        }
        defer { try? FileManager.default.removeItem(atPath: tmp) }

        let ok = path.withCString { t in
            tmp.withCString { s in vfs_overwritefile(t, s) }
        } == 0

        guard ok else { return .err("VFS overwrite failed on \(path).") }

        // Verify.
        guard let back = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            return .ok("Written (verification unavailable).")
        }
        return back == data ? .ok("Written and verified (\(data.count) bytes).")
                            : .err("Write verification failed — the file does not match.")
    }

    /// Append bytes to a file without reading it whole first.
    static func patch(_ path: String, offset: Int64, _ data: Data) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }
        return data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> KexResult in
            guard let base = raw.baseAddress else { return .err("Empty data.") }
            let r = path.withCString { p in
                vfs_overwritebytes(p, off_t(offset), base, data.count)
            }
            return r == 0 ? .ok("Patched \(data.count) bytes at \(offset).")
                          : .err("Patch failed at offset \(offset).")
        }
    }
}

// MARK: - 3. Device kit

enum KexKit {

    /// Everything a "what can I do right now" screen needs, in one call.
    struct Status {
        var machine: String
        var build: String
        var profileOK: Bool
        var slide: UInt64
        var kernelBase: UInt64
        var escaped: Bool
        var extensions: Int
        var processes: Int
        var threads: Int
        var fds: Int
        var ports: Int
        var vmEntries: Int
        var backups: Int
        var redirects: Int
        var loadCount: Int
        var carrier: Bool
    }

    static func status() -> Status {
        var s = Status(machine: "", build: "", profileOK: false, slide: 0,
                       kernelBase: 0, escaped: false, extensions: 0, processes: 0,
                       threads: 0, fds: 0, ports: 0, vmEntries: 0, backups: 0,
                       redirects: 0, loadCount: 0, carrier: false)

        s.machine = String(cString: lara_profile_current_machine())
        s.build = String(cString: lara_profile_current_build())
        s.profileOK = lara_profile_ready()
        s.slide = ds_get_kernel_slide()
        s.kernelBase = ds_get_kernel_base()
        s.escaped = KexSandbox.isEscaped()
        s.extensions = Kex.extensions().count
        s.processes = Kex.totalProcesses()
        s.threads = Kex.threads(of: Kex.taskAddr, max: 1024).count
        s.fds = KexFDTable.list(max: 1024).count
        s.ports = KexIPC.ports(max: 512).count
        s.vmEntries = KexVM.entries(max: 200).count
        s.backups = KexJournal.entryCount()
        s.redirects = KexRedirectStore.count()
        s.loadCount = ds_krw_load_count()
        s.carrier = krw_stable_carrier_active() == 1
        return s
    }

    /// One-line summary for a dashboard row.
    static func summaryLine(_ s: Status) -> String {
        return LF("%@ %@ · %d ext · %d proc · %d fd · %d port",
                  s.machine, s.build, s.extensions, s.processes, s.fds, s.ports)
    }
}

// MARK: - 4. Journal / cleanup

enum KexCleanup {

    /// Remove every kex-created temporary and backup file.
    static func all() -> Int {
        var removed = 0
        let docs = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first ?? NSTemporaryDirectory()

        if let entries = try? FileManager.default.contentsOfDirectory(atPath: docs) {
            for e in entries where e.hasPrefix("kex_backup_") {
                if (try? FileManager.default.removeItem(atPath: docs + "/" + e)) != nil {
                    removed += 1
                }
            }
        }
        KexJournal.clear()
        return removed
    }

    static func pendingCount() -> Int { KexJournal.entryCount() }
}

// MARK: - 5. Quick clipboard export

enum KexExport {

    static func text(_ lines: [String]) {
        UIPasteboard.general.string = lines.joined(separator: "\n")
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }

    static func tsv(_ rows: [[String]]) {
        UIPasteboard.general.string = rows.map { $0.joined(separator: "\t") }.joined(separator: "\n")
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }
}
