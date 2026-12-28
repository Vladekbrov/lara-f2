//
//  Kex.swift
//  lara
//
//  Swift façade over the new kx kernel primitives (kexploit/pe/kx.m) plus
//  high-level features built on the existing libkrw / vfs / sbx / apfs paths.
//
//  Everything here is data-only: no RO/SPTM writes, no kernel code execution,
//  no launchd persistence.
//

import Foundation
import UIKit

// MARK: - Result type

struct KexResult {
    var ok: Bool
    var message: String
    static func ok(_ m: String = "") -> KexResult { KexResult(ok: true, message: m) }
    static func err(_ m: String) -> KexResult { KexResult(ok: false, message: m) }
}

// MARK: - Models

struct KexProc: Identifiable {
    var id: UInt64 { proc }
    let proc: UInt64
    let task: UInt64
    let pid: UInt32
    let uid: UInt32
    let gid: UInt32
    let pflag: UInt32
    let name: String
}

struct KexTaskInfo {
    let task: UInt64
    let threads: UInt32
    let vmMap: UInt64
    let pmap: UInt64
    let itkSpace: UInt64
    let excGuard: UInt32
}

struct KexExtension: Identifiable {
    var id: UInt64 { UInt64(bucket) << 40 | UInt64(index) }
    let index: Int
    let bucket: UInt32
    let cls: String
    let path: String
    let data: UInt64
    let len: UInt64
    let handle: UInt64
}

struct KexDirEntry: Identifiable {
    var id: String { name }
    let name: String
    let dType: UInt8
    let uid: UInt32
    let gid: UInt32
    let mode: UInt16
    var isDir: Bool { dType == 4 }
    var isLink: Bool { dType == 10 }
}

// MARK: - C helpers

/// Copy a NUL-terminated C string out of a fixed-size struct field.
private func kxcstr<T>(_ base: T, _ offset: Int, _ max: Int) -> String {
    var bytes = [UInt8](repeating: 0, count: max)
    let p = UnsafeRawPointer(base).advanced(by: offset)
    for i in 0..<max {
        let b = p.load(fromByteOffset: i, as: UInt8.self)
        if b == 0 { break }
        bytes[i] = b
    }
    if let end = bytes.firstIndex(of: 0) { bytes = Array(bytes[..<end]) }
    return String(decoding: bytes, as: UTF8.self)
}

// MARK: - The façade

enum Kex {

    // -----------------------------------------------------------------------
    // readiness / state
    // -----------------------------------------------------------------------

    static var isReady: Bool { ds_is_ready() && kx_isready() }

    static func bootstrap() { _ = kx_isready() }
    static func invalidate() { kx_invalidate() }

    static var kernelBase: UInt64 { ds_get_kernel_base() }
    static var kernelSlide: UInt64 { ds_get_kernel_slide() }

    static var procAddr: UInt64     { kx_ctx_proc() }
    static var taskAddr: UInt64     { kx_ctx_task() }
    static var procRO: UInt64       { kx_ctx_procro() }
    static var ucredAddr: UInt64    { kx_ctx_ucred() }
    static var labelAddr: UInt64    { kx_ctx_label() }
    static var sandboxAddr: UInt64  { kx_ctx_sandbox() }
    static var extSetAddr: UInt64   { kx_ctx_extset() }
    static var rootVnode: UInt64    { kx_ctx_rootvnode() }

    // -----------------------------------------------------------------------
    // 1. kernel memory
    // -----------------------------------------------------------------------

    /// Read a single qword, reporting failure distinctly from a real zero.
    static func readQword(_ addr: UInt64) -> (ok: Bool, value: UInt64) {
        var v: UInt64 = 0
        let ok = ds_kread64_checked(addr, &v)
        return (ok, v)
    }

    /// Dump `len` bytes at `addr` to a hexdump file in Documents.
    static func dumpMemory(_ addr: UInt64, _ len: Int, tag: String = "mem") -> KexResult {
        guard isReady else { return .err("Kernel R/W is not ready.") }
        guard addr != 0, len > 0 else { return .err("Bad address or length.") }
        guard let path = kx_dumpfile(addr, UInt(len), tag) else {
            return .err("Dump failed — the address may be unmapped.")
        }
        defer { unlink(path) }
        return .ok("Dumped \(len) bytes at 0x\(String(addr, radix: 16)) → \(path)")
    }

    // -----------------------------------------------------------------------
    // 2. kernel scan
    // -----------------------------------------------------------------------

    static func scanQword(_ start: UInt64, _ len: Int, _ want: UInt64,
                          maxHits: Int = 256) -> [UInt64] {
        guard isReady else { return [] }
        var n: Int32 = 0
        guard let hits = kx_scan_qword(start, UInt(len), want, &n, UInt(maxHits)) else { return [] }
        defer { kx_freehits(hits) }
        let arr = UnsafeBufferPointer(start: hits, count: Int(n))
        return arr.map { $0.pointee.addr }
    }

    static func scanString(_ start: UInt64, _ len: Int, _ want: String,
                           maxHits: Int = 64) -> [UInt64] {
        guard isReady else { return [] }
        var n: Int32 = 0
        guard let hits = kx_scan_string(start, UInt(len), want, &n, UInt(maxHits)) else { return [] }
        defer { kx_freehits(hits) }
        let arr = UnsafeBufferPointer(start: hits, count: Int(n))
        return arr.map { $0.pointee.addr }
    }

    // -----------------------------------------------------------------------
    // 3. processes
    // -----------------------------------------------------------------------

    /// Walk the kernel allproc list. `filter` may be a process name or nil.
    static func processes(filter: String? = nil) -> [KexProc] {
        guard isReady else { return [] }
        var n: Int32 = 0
        let raw: UnsafeMutablePointer<kx_proc_t>? = filter.map { kx_proclist($0, &n) }
            ?? kx_proclist(nil, &n)
        guard let raw else { return [] }
        defer { kx_freeprocs(raw) }

        let count = Int(n)
        guard count > 0 else { return [] }
        let buf = UnsafeBufferPointer(start: raw, count: count)

        return buf.map { e -> KexProc in
            KexProc(proc: e.pointee.proc,
                    task: e.pointee.task,
                    pid: e.pointee.pid,
                    uid: e.pointee.uid,
                    gid: e.pointee.gid,
                    pflag: e.pointee.pflag,
                    name: kxcstr(e, MemoryLayout<kx_proc_t>.offset(of: \.name) ?? 0, 64))
        }
    }

    static func process(named: String) -> UInt64 { kx_procbyname(named) }
    static func totalProcesses() -> Int { Int(kx_totalprocs()) }
    static func countProcesses(named: String) -> Int { Int(kx_countprocs(named)) }

    static func pflag(_ proc: UInt64) -> UInt32 { kx_proc_pflag(proc) }
    static func isSandboxed(_ proc: UInt64) -> Bool { kx_proc_is_sandboxed(proc) }

    // -----------------------------------------------------------------------
    // 4. tasks
    // -----------------------------------------------------------------------

    static func taskInfo(_ task: UInt64) -> KexTaskInfo? {
        guard isReady else { return nil }
        var info = kx_taskinfo_t()
        guard kx_taskinfo(task, &info) else { return nil }
        return KexTaskInfo(task: info.task,
                           threads: info.nthrs,
                           vmMap: info.vm_map,
                           pmap: info.pmap,
                           itkSpace: info.itk_space,
                           excGuard: info.exc_guard)
    }

    static func threads(of task: UInt64, max: Int32 = 512) -> [UInt64] {
        guard isReady else { return [] }
        var n: Int32 = 0
        guard let arr = kx_taskthreads(task, &n, max) else { return [] }
        defer { kx_freearray(arr) }
        return Array(UnsafeBufferPointer(start: arr, count: Int(n)))
    }

    // -----------------------------------------------------------------------
    // 5. guarded patching
    // -----------------------------------------------------------------------

    @discardableResult
    static func patchBits(_ addr: UInt64, mask: UInt64, value: UInt64) -> KexResult {
        guard isReady else { return .err("Kernel R/W is not ready.") }
        let (ok, old) = readQword(addr)
        guard ok else { return .err("Could not read 0x\(String(addr, radix: 16)).") }
        let new = (old & ~mask) | (value & mask)
        guard ds_kwrite64_checked(addr, new) else {
            return .err("Write to 0x\(String(addr, radix: 16)) failed verification.")
        }
        return .ok("0x\(String(old, radix: 16)) → 0x\(String(new, radix: 16))")
    }

    /// Read n qwords at addr and return them (for undo stacks in the UI).
    static func readQwords(_ addr: UInt64, _ n: Int) -> [UInt64] {
        guard isReady, n > 0 else { return [] }
        var out = [UInt64]()
        out.reserveCapacity(n)
        for i in 0..<n {
            let (ok, v) = readQword(addr + UInt64(i) * 8)
            if !ok { break }
            out.append(v)
        }
        return out
    }

    // -----------------------------------------------------------------------
    // 6. sandbox extensions
    // -----------------------------------------------------------------------

    static func extensions() -> [KexExtension] {
        guard isReady else { return [] }
        var n: Int32 = 0
        guard let raw = kx_sbxenumerate(&n) else { return [] }
        defer { kx_freeexts(raw) }

        let count = Int(n)
        guard count > 0 else { return [] }
        let buf = UnsafeBufferPointer(start: raw, count: count)

        return buf.enumerated().map { i, e -> KexExtension in
            KexExtension(index: i,
                         bucket: e.pointee.bucket,
                         cls: kxcstr(e, MemoryLayout<kx_ext_t>.offset(of: \.cls) ?? 0, 64),
                         path: kxcstr(e, MemoryLayout<kx_ext_t>.offset(of: \.path) ?? 0, 256),
                         data: e.pointee.data,
                         len: e.pointee.len,
                         handle: e.pointee.handle)
        }
    }

    // -----------------------------------------------------------------------
    // 7. directory listing with ownership
    // -----------------------------------------------------------------------

    static func listDir(_ path: String) -> [KexDirEntry] {
        guard isReady else { return [] }
        var n: Int32 = 0
        guard let raw = kx_listdir_full(path, &n) else { return [] }
        defer { kx_freedirents(raw) }

        let count = Int(n)
        guard count > 0 else { return [] }
        let buf = UnsafeBufferPointer(start: raw, count: count)

        return buf.map { e -> KexDirEntry in
            KexDirEntry(name: kxcstr(e, MemoryLayout<kx_dirent_t>.offset(of: \.name) ?? 0, 256),
                        dType: e.pointee.d_type,
                        uid: e.pointee.uid,
                        gid: e.pointee.gid,
                        mode: e.pointee.mode)
        }
    }

    // -----------------------------------------------------------------------
    // 8. symbols
    // -----------------------------------------------------------------------

    static func symbol(_ name: String) -> UInt64 { kx_ksym(name) }
}
