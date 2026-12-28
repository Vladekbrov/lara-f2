//
//  KexDeep.swift
//  lara
//
//  Third batch: deeper kernel primitives that go beyond inspection into
//  controlled mutation, all still data-only.
//
//  Rules unchanged: no RO/SPTM writes, no kernel code execution, no
//  launchd persistence. Every write is verified by reading it back.
//

import Foundation
import UIKit

// MARK: - 1. vm_map_entry protection editor
//
// vfs.m already knows how to flip the prot/maxprot bits of *our own* mapping.
// This exposes that as a general, inspectable tool: list the entries of our
// vm_map, show their ranges and protection, and patch one.

struct KexVMEntry: Identifiable {
    var id: UInt64 { addr }
    let addr: UInt64
    let start: UInt64
    let end: UInt64
    let next: UInt64
    let objectOrDelta: UInt64
    let flags: UInt32
    var prot: UInt32 { (flags & 0x70) >> 4 }
    var maxprot: UInt32 { (flags & 0xf00) >> 8 }
    var size: UInt64 { end &- start }
}

enum KexVM {

    // vm_map / vm_map_entry layout, matching offsets.h + the 27.0 profile.
    private static let OFF_MAP_HDR        = UInt64(off_vm_map_hdr)
    private static let OFF_MAP_NENTRIES   = UInt64(off_vm_map_header_nentries)
    private static let OFF_ENTRY_NEXT     = UInt64(off_vm_map_entry_links_next)
    private static let OFF_ENTRY_START    = UInt64(0x10)
    private static let OFF_ENTRY_END      = UInt64(0x18)
    private static let OFF_ENTRY_OBJDELTA = UInt64(off_vm_map_entry_vme_object_or_delta)
    private static let OFF_ENTRY_FLAGS    = UInt64(0x38)

    private static let PROT_SHIFT: UInt32 = 4
    private static let MAXPROT_SHIFT: UInt32 = 8
    private static let PROT_MASK: UInt32 = 0x70
    private static let MAXPROT_MASK: UInt32 = 0xf00

    /// Walk our task's vm_map and return up to `max` entries.
    static func entries(max: Int = 400) -> [KexVMEntry] {
        guard Kex.isReady else { return [] }
        let task = Kex.taskAddr
        guard task != 0 else { return [] }

        let (okMap, mapRaw) = Kex.readQword(task + UInt64(off_task_map))
        guard okMap else { return [] }
        let map = lara_profile_preserve_ptr(mapRaw)

        // The header can keep the first entry at +0x00 or +0x08 depending on
        // the build; vfs.m tries both, so do the same.
        var out = [KexVMEntry]()
        for headerOff in [UInt64(0), UInt64(8)] {
            let (okE, firstRaw) = Kex.readQword(map + headerOff)
            guard okE else { continue }
            var entry = lara_profile_preserve_ptr(firstRaw)
            var guardCount = 0
            while entry != 0 && guardCount < max {
                guardCount += 1
                let (ok, start) = Kex.readQword(entry + OFF_ENTRY_START)
                if !ok { break }
                let (_, end) = Kex.readQword(entry + OFF_ENTRY_END)
                let (_, next) = Kex.readQword(entry + OFF_ENTRY_NEXT)
                let (_, obj) = Kex.readQword(entry + OFF_ENTRY_OBJDELTA)
                let flags = ds_kread32(entry + OFF_ENTRY_FLAGS)

                out.append(KexVMEntry(addr: entry, start: start, end: end,
                                      next: next, objectOrDelta: obj, flags: flags))
                if next == 0 || next == entry { break }
                entry = lara_profile_preserve_ptr(next)
            }
            if !out.isEmpty { break }
        }
        return out
    }

    /// Flip a single entry's prot/maxprot to read+write. Returns the result.
    static func makeWritable(_ entry: UInt64) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }
        let flags = ds_kread32(entry + OFF_ENTRY_FLAGS)
        var nw = flags
        nw = (nw & ~PROT_MASK) | (PROT_SHIFT << 4) | (3 << 4)      // prot = 3
        nw = (nw & ~MAXPROT_MASK) | (3 << MAXPROT_SHIFT)           // maxprot = 3
        if nw == flags { return .ok("Already read+write.") }
        guard ds_kwrite64_checked(entry + OFF_ENTRY_FLAGS, UInt64(nw)) else {
            return .err("Could not patch the entry flags.")
        }
        return .ok(String(format: "0x%x → 0x%x", flags, nw))
    }

    static func entryCount() -> Int { entries(max: 2000).count }
}

// MARK: - 2. File descriptor inspector
//
// Walk our own filedesc table and report every open descriptor with its
// vnode, name and type.

struct KexFD: Identifiable {
    var id: Int32 { fd }
    let fd: Int32
    let vnode: UInt64
    let name: String
    let dType: UInt8
}

enum KexFDTable {

    private static let OFF_FD_OFILES = UInt64(off_filedesc_fd_ofiles)

    static func list(max: Int = 512) -> [KexFD] {
        guard Kex.isReady else { return [] }
        let proc = Kex.procAddr
        guard proc != 0 else { return [] }

        let (okFd, fdRaw) = Kex.readQword(proc + UInt64(off_proc_p_fd))
        guard okFd else { return [] }
        let fd = lara_profile_preserve_ptr(fdRaw)

        let (okOf, ofilesRaw) = Kex.readQword(fd + OFF_FD_OFILES)
        guard okOf else { return [] }
        let ofiles = lara_profile_preserve_ptr(ofilesRaw)

        var out = [KexFD]()
        for i in 0..<max {
            let (ok, fpRaw) = Kex.readQword(ofiles + UInt64(i) * 8)
            if !ok { break }
            let fp = lara_profile_preserve_ptr(fpRaw)
            if fp == 0 { continue }

            let (okGlob, globRaw) = Kex.readQword(fp + UInt64(off_fileproc_fp_glob))
            guard okGlob else { continue }
            let glob = lara_profile_preserve_ptr(globRaw)

            let (okVn, vnRaw) = Kex.readQword(glob + UInt64(off_fileglob_fg_data))
            guard okVn else { continue }
            let vn = lara_profile_preserve_ptr(vnRaw)
            if vn == 0 { continue }

            var name = ""
            let (okName, namePtr) = Kex.readQword(vn + UInt64(off_vnode_v_name))
            if okName {
                let p = lara_profile_preserve_ptr(namePtr)
                if p != 0 {
                    var buf = [CChar](repeating: 0, count: 128)
                    if kread_buf(p, &buf, 127) == 0 {
                        name = String(cString: buf)
                    }
                }
            }

            let vt = ds_kread32(vn + 0x71)
            out.append(KexFD(fd: Int32(i), vnode: vn, name: name, dType: UInt8(vt)))
        }
        return out
    }
}

// MARK: - 3. Mach IPC port inspector
//
// Read our own ipc space table and report the ports we hold.

struct KexPort: Identifiable {
    var id: UInt32 { name }
    let name: UInt32
    let object: UInt64
    let kobject: UInt64
}

enum KexIPC {

    private static let OFF_IS_TABLE = UInt64(off_ipc_space_is_table)
    private static let OFF_IE_OBJECT = UInt64(off_ipc_entry_ie_object)
    private static let OFF_IP_KOBJECT = UInt64(off_ipc_port_ip_kobject)

    static func ports(max: Int = 256) -> [KexPort] {
        guard Kex.isReady else { return [] }
        let task = Kex.taskAddr
        guard task != 0 else { return [] }

        let (okSpace, spaceRaw) = Kex.readQword(task + UInt64(off_task_itk_space))
        guard okSpace else { return [] }
        let space = lara_profile_preserve_ptr(spaceRaw)

        let (okTable, tableRaw) = Kex.readQword(space + OFF_IS_TABLE)
        guard okTable else { return [] }
        let table = lara_profile_preserve_ptr(tableRaw)

        let entrySize = UInt64(sizeof_ipc_entry)
        guard entrySize > 0 else { return [] }

        var out = [KexPort]()
        for i in 0..<max {
            let entry = table + UInt64(i) * entrySize
            let (okObj, objRaw) = Kex.readQword(entry + OFF_IE_OBJECT)
            if !okObj { break }
            let obj = lara_profile_preserve_ptr(objRaw)
            if obj == 0 { continue }

            let (_, koRaw) = Kex.readQword(obj + OFF_IP_KOBJECT)
            out.append(KexPort(name: UInt32(i), object: obj,
                               kobject: lara_profile_preserve_ptr(koRaw)))
        }
        return out
    }
}

// MARK: - 4. Kernel string finder across a symbol neighborhood
//
// Useful for finding __cstring references near a known kernel address.

enum KexStrings {

    /// Pull printable ASCII runs out of a kernel range.
    static func runs(_ start: UInt64, _ len: Int, minRun: Int = 4,
                     limit: Int = 200) -> [(addr: UInt64, text: String)] {
        guard Kex.isReady, len > 0 else { return [] }

        let bytes = UnsafeMutablePointer<UInt8>.allocate(capacity: len)
        defer { bytes.deallocate() }

        guard kread_buf(start, bytes, UInt(len)) == 0 else { return [] }

        var out = [(UInt64, String)]()
        var cur = [UInt8]()
        var curStart: UInt64 = 0

        for i in 0..<len {
            let c = bytes[i]
            if c >= 0x20 && c < 0x7f {
                if cur.isEmpty { curStart = start + UInt64(i) }
                cur.append(c)
            } else {
                if cur.count >= minRun {
                    out.append((curStart, String(decoding: cur, as: UTF8.self)))
                    if out.count >= limit { return out }
                }
                cur.removeAll(keepingCapacity: true)
            }
        }
        if cur.count >= minRun, out.count < limit {
            out.append((curStart, String(decoding: cur, as: UTF8.self)))
        }
        return out
    }
}

// MARK: - 5. Safe "undo journal" for any kernel write

enum KexUndo {

    private struct Entry {
        let addr: UInt64
        let old: UInt64
    }

    private static var journal = [Entry]()

    /// Record the current value at addr so it can be restored later.
    static func record(_ addr: UInt64) -> Bool {
        let (ok, v) = Kex.readQword(addr)
        guard ok else { return false }
        journal.append(Entry(addr: addr, old: v))
        return true
    }

    /// Write a new value, recording the old one first.
    static func write(_ addr: UInt64, _ value: UInt64) -> KexResult {
        guard record(addr) else { return .err("Could not read the current value.") }
        guard ds_kwrite64_checked(addr, value) else {
            return .err("Write failed verification.")
        }
        return .ok(String(format: "0x%llx: 0x%llx → 0x%llx", addr,
                          journal.last!.old, value))
    }

    static func undoAll() -> Int {
        var ok = 0
        for e in journal.reversed() {
            if ds_kwrite64_checked(e.addr, e.old) { ok += 1 }
        }
        let n = journal.count
        journal.removeAll()
        return n == ok ? ok : -1
    }

    static func pendingCount() -> Int { journal.count }

    static func clear() { journal.removeAll() }
}
