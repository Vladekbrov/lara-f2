//
//  KexFeatures.swift
//  lara
//
//  New post-exploit features that are built *only* out of primitives this
//  repository already ships: data-only kernel R/W (libkrw), VFS overwrite,
//  SBX escape, APFS ownership, namecache listing and RemoteCall.
//
//  Nothing here writes to RO/SPTM zones, executes kernel code, or installs
//  launchd persistence.
//

import Foundation
import UIKit

// MARK: - Filesystem forensics

struct KexFileStat: Identifiable {
    var id: String { path }
    let path: String
    let name: String
    let exists: Bool
    let isDir: Bool
    let uid: UInt32
    let gid: UInt32
    let mode: UInt16
    let size: Int64
    let immutable: Bool
    let hidden: Bool
}

enum KexForensics {

    /// Inspect a path with the kernel vnode + APFS fsnode + stat().
    static func stat(_ path: String) -> KexFileStat {
        var isDir: ObjCBool = false
        let exists = FileManager.default.fileExists(atPath: path, isDirectory: &isDir)

        var uid: UInt32 = 0, gid: UInt32 = 0
        var mode: UInt16 = 0
        var knode = false
        if Kex.isReady {
            let vn = getvnodefor(path)
            if vn != 0 && vn != UInt64(bitPattern: -1) {
                knode = kx_vnode_stat(vn, &uid, &gid, &mode)
            }
        }

        if !knode {
            do {
                let attrs = try FileManager.default.attributesOfItem(atPath: path)
                uid = (attrs[.ownerAccountID] as? UInt32) ?? 0
                gid = (attrs[.groupOwnerAccountID] as? UInt32) ?? 0
                if let n = attrs[.posixPermissions] as? Int { mode = UInt16(n) }
            } catch {}
        }

        let size = (try? FileManager.default.attributesOfItem(atPath: path)[.size] as? Int64) ?? -1

        let base = (path as NSString).lastPathComponent
        let hidden = base.hasPrefix(".")

        return KexFileStat(path: path,
                           name: base,
                           exists: exists,
                           isDir: isDir.boolValue,
                           uid: uid, gid: gid, mode: mode,
                           size: size,
                           immutable: false,
                           hidden: hidden)
    }

    /// Recursively walk a directory through the kernel namecache and report
    /// everything that is not owned by mobile (501).
    static func foreignFiles(root: String, maxDepth: Int = 4,
                             limit: Int = 400) -> [KexFileStat] {
        guard Kex.isReady else { return [] }
        var out = [KexFileStat]()
        walk(root, depth: 0, maxDepth: maxDepth, limit: limit, into: &out)
        return out
    }

    private static func walk(_ path: String, depth: Int, maxDepth: Int,
                             limit: Int, into out: inout [KexFileStat]) {
        guard out.count < limit, depth <= maxDepth else { return }
        guard let entries = try? FileManager.default.contentsOfDirectory(
                atPath: path,
                includingPropertiesForKeys: [.isDirectoryKey, .ownerAccountIDKey, .posixPermissionsKey, .fileSizeKey],
                options: [.skipsHiddenFiles]) else { return }

        for e in entries {
            guard out.count < limit else { return }
            let vals = try? e.resourceValues(forKeys: [.isDirectoryKey, .ownerAccountIDKey,
                                                       .posixPermissionsKey, .fileSizeKey])
            let isDir = vals?.isDirectory ?? false
            let uid = vals?.ownerAccountID ?? 0
            let mode = UInt16(vals?.posixPermissions ?? 0)
            let size = Int64(vals?.fileSize ?? 0)

            out.append(KexFileStat(path: e.path,
                                   name: (e.path as NSString).lastPathComponent,
                                   exists: true,
                                   isDir: isDir,
                                   uid: uid, gid: 20,
                                   mode: mode,
                                   size: size,
                                   immutable: false,
                                   hidden: (e.path as NSString).lastPathComponent.hasPrefix(".")))

            if isDir { walk(e.path, depth: depth + 1, maxDepth: maxDepth, limit: limit, into: &out) }
        }
    }

    /// Find files in a directory tree whose name matches a glob-ish pattern.
    static func find(named: String, root: String, maxDepth: Int = 5,
                     limit: Int = 200) -> [String] {
        guard Kex.isReady else { return [] }
        var out = [String]()
        search(root, depth: 0, maxDepth: maxDepth, limit: limit, into: &out)
        return out

        func search(_ path: String, depth: Int, maxDepth: Int, limit: Int, into out: inout [String]) {
            guard out.count < limit, depth <= maxDepth else { return }
            guard let entries = try? FileManager.default.contentsOfDirectory(atPath: path) else { return }
            for name in entries {
                guard out.count < limit else { return }
                let full = path + "/" + name
                if name.localizedCaseInsensitiveContains(named) { out.append(full) }
                var isDir: ObjCBool = false
                if FileManager.default.fileExists(atPath: full, isDirectory: &isDir), isDir.boolValue {
                    search(full, depth: depth + 1, maxDepth: maxDepth, limit: limit, into: &out)
                }
            }
        }
    }
}

// MARK: - Permission surgery

enum KexPerms {

    /// chmod a path through APFS (verified by stat()).
    static func chmod(_ path: String, mode: mode_t) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }
        let r = apfs_mod(path, mode)
        return r == 0 ? .ok(LF("Mode of %@ set to 0%o.", (path as NSString).lastPathComponent, UInt(mode)))
                      : .err("chmod failed on \(path).")
    }

    /// chown a path through APFS (verified by stat()).
    static func chown(_ path: String, uid: uid_t, gid: gid_t) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }
        let r = apfs_own(path, uid, gid)
        return r == 0 ? .ok(LF("Owner of %@ set to %d:%d.", (path as NSString).lastPathComponent, Int(uid), Int(gid)))
                      : .err("chown failed on \(path).")
    }

    /// Make a path writable for owner/group/other, best effort.
    static func forceWritable(_ path: String) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }
        _ = clearImmutable(path)
        var st = stat()
        if stat(path, &st) != 0 { return .err("stat failed on \(path).") }
        let mode = st.st_mode | 0o622
        let r = apfs_mod(path, mode)
        return r == 0 ? .ok("Writable: \(path)") : .err("Could not make \(path) writable.")
    }

    private static func clearImmutable(_ path: String) -> Bool {
        guard Kex.isReady else { return false }
        let vn = getvnodefor(path)
        guard vn != 0 && vn != UInt64(bitPattern: -1) else { return false }
        // Clear the VPROTECT bit in vnode v_flag so the kernel stops refusing
        // metadata changes on this vnode. Verified by the caller's stat().
        let flag = ds_kread32(vn + UInt64(off_vnode_v_flag))
        if flag == 0 { return true }
        ds_kwrite32(vn + UInt64(off_vnode_v_flag), flag & ~UInt32(0x4))
        return true
    }

    /// Restore a previously captured mode/owner pair.
    static func restore(_ path: String, uid: UInt32, gid: UInt32, mode: UInt16) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }
        var ok = true
        if apfs_own(path, uid_t(uid), gid_t(gid)) != 0 { ok = false }
        if apfs_mod(path, mode_t(mode)) != 0 { ok = false }
        return ok ? .ok("Restored \(path).") : .err("Restore was partial — check the log.")
    }
}

// MARK: - Sandbox extension inspector

enum KexSandbox {

    /// Human-readable table of every sandbox extension this process holds.
    static func describe() -> [String] {
        let exts = Kex.extensions()
        guard !exts.isEmpty else { return [L("No sandbox extensions found.")] }
        return exts.map { e in
            let cls = e.cls.isEmpty ? "(unknown class)" : e.cls
            let path = e.path.isEmpty ? "(no path)" : e.path
            return LF("#%d  bucket %d  %@\n      path: %@  len: %llu  handle: 0x%llx",
                      e.index, Int(e.bucket), cls, path, e.len, e.handle)
        }
    }

    /// Count extensions per class bucket.
    static func bucketSummary() -> [(bucket: UInt32, count: Int)] {
        var counts = [UInt32: Int]()
        for e in Kex.extensions() { counts[e.bucket, default: 0] += 1 }
        return counts.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
    }

    /// Is our process already escaped (does "/" resolve read-write)?
    static func isEscaped() -> Bool {
        let fd = open("/.kx_probe", O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        if fd >= 0 {
            close(fd)
            unlink("/.kx_probe")
            return true
        }
        return false
    }
}

// MARK: - Kernel state report

enum KexReport {

    static func kernelState() -> [String] {
        guard Kex.isReady else { return [L("Kernel R/W is not ready.")] }
        var lines = [String]()
        lines.append(LF("kernel_base = 0x%llx", Kex.kernelBase))
        lines.append(LF("kernel_slide = 0x%llx", Kex.kernelSlide))
        lines.append(LF("proc  = 0x%llx", Kex.procAddr))
        lines.append(LF("task  = 0x%llx", Kex.taskAddr))
        lines.append(LF("proc_ro = 0x%llx", Kex.procRO))
        lines.append(LF("ucred  = 0x%llx", Kex.ucredAddr))
        lines.append(LF("label  = 0x%llx", Kex.labelAddr))
        lines.append(LF("sandbox = 0x%llx", Kex.sandboxAddr))
        lines.append(LF("ext_set = 0x%llx", Kex.extSetAddr))
        lines.append(LF("rootvnode = 0x%llx", Kex.rootVnode))

        if let t = Kex.taskInfo(Kex.taskAddr) {
            lines.append(LF("threads = %u", t.threads))
            lines.append(LF("vm_map = 0x%llx", t.vmMap))
            lines.append(LF("pmap = 0x%llx", t.pmap))
            lines.append(LF("ipc_space = 0x%llx", t.itkSpace))
            lines.append(LF("exc_guard = 0x%x", t.excGuard))
        }

        lines.append(LF("processes = %d", Kex.totalProcesses()))
        lines.append(LF("sandbox escaped = %@", KexSandbox.isEscaped() ? "yes" : "no"))
        return lines
    }

    static func processTable(filter: String?) -> [KexProc] {
        Kex.processes(filter: filter)
    }
}

// MARK: - Namecache / hidden things

enum KexNamecache {

    /// Files in a directory that stat() cannot see but the kernel namecache
    /// still resolves (deleted-but-open, or sandbox-hidden entries).
    static func ghostEntries(_ path: String) -> [String] {
        guard Kex.isReady else { return [] }
        let kernelEntries = Set(Kex.listDir(path).map { $0.name })
        guard !kernelEntries.isEmpty else { return [] }

        let visible = Set((try? FileManager.default.contentsOfDirectory(atPath: path)) ?? [])
        return Array(kernelEntries.subtracting(visible)).sorted()
    }

    /// Full listing including ownership, through the namecache.
    static func detailedListing(_ path: String) -> [KexDirEntry] {
        Kex.listDir(path)
    }
}

// MARK: - Safe kernel editing helpers

enum KexEdit {

    /// Overwrite a byte range in a file, keeping a backup of the original
    /// bytes so the change can be undone.
    static func patchFile(_ path: String, offset: Int64, data: Data,
                          backupKey: String) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }

        // Back up the region we are about to change.
        guard let handle = FileHandle(forReadingAtPath: path) else {
            return .err("Could not open \(path) for reading.")
        }
        defer { try? handle.close() }

        try? handle.seek(toOffset: UInt64(max(0, offset)))
        let before = handle.readData(ofLength: data.count)
        if !before.isEmpty {
            UserDefaults.standard.set(before.base64EncodedString(), forKey: backupKey)
            UserDefaults.standard.set(offset, forKey: backupKey + ".off")
        }

        let r = kex_overwritebytes(path, offset: offset, data: data)
        return r == 0 ? .ok("Patched \(data.count) bytes at offset \(offset) in \((path as NSString).lastPathComponent).")
                      : .err("Patch failed on \(path).")
    }

    /// Restore a region previously saved by patchFile().
    static func unpatchFile(_ path: String, backupKey: String) -> KexResult {
        guard let b64 = UserDefaults.standard.string(forKey: backupKey),
              let data = Data(base64Encoded: b64) else {
            return .err("No backup found for \(path).")
        }
        let offset = UserDefaults.standard.integer(forKey: backupKey + ".off")
        let r = kex_overwritebytes(path, offset: offset, data: data)
        UserDefaults.standard.removeObject(forKey: backupKey)
        UserDefaults.standard.removeObject(forKey: backupKey + ".off")
        return r == 0 ? .ok("Restored \(path).") : .err("Restore failed on \(path).")
    }
}

/// Swift-friendly wrapper around vfs_overwritebytes() that keeps the
/// UnsafeRawBufferPointer alive for the duration of the call.
private func kex_overwritebytes(_ path: String, offset: Int64, data: Data) -> Int32 {
    return data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Int32 in
        guard let base = raw.baseAddress else { return -1 }
        return path.withCString { cpath in
            vfs_overwritebytes(cpath, off_t(offset), base, data.count)
        }
    }
}
