//
//  KexTweaks.swift
//  lara
//
//  A second batch of new features, again built only from primitives this
//  repository already ships. These are the "tweak" side of Kernel Lab:
//  things that change observable device behaviour, not just inspect it.
//
//  Data-only throughout: no RO/SPTM writes, no kernel code execution, no
//  launchd persistence.
//

import Foundation
import UIKit

// MARK: - 1. Icon grid / layout via MobileGestalt

enum KexGestalt {

    /// The MobileGestalt cache file for this device.
    static let cachePath = "/var/mobile/Library/Caches/com.apple MobileGestalt.cache.plist"
    static let mgPath    = "/var/Managed Preferences/mobile/.GlobalPreferences.plist"

    /// Write a set of MobileGestalt keys, then ask cfprefsd to drop its cache.
    static func writeKeys(_ keys: [(String, Any)]) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }

        var dict = NSMutableDictionary()
        if let existing = NSDictionary(contentsOfFile: cachePath) as? [String: Any] {
            dict = existing as NSMutableDictionary
        }
        for (k, v) in keys {
            if v is NSNull { dict.removeObject(forKey: k) }
            else { dict.setValue(v, forKey: k) }
        }

        guard let data = try? PropertyListSerialization.data(fromPropertyList: dict,
                                                             format: .binary, options: 0) else {
            return .err("Could not serialize the MobileGestalt cache.")
        }

        let tmp = NSTemporaryDirectory() + "kex_mg_\(arc4random()).plist"
        try? data.write(to: URL(fileURLWithPath: tmp))
        let r = mgr_overwrite(cachePath, tmp)
        try? FileManager.default.removeItem(atPath: tmp)

        if r.ok { lara_flush_cfprefsd() }
        return r
    }

    private static func mgr_overwrite(_ target: String, _ source: String) -> KexResult {
        let ok = target.withCString { t in
            source.withCString { s in vfs_overwritefile(t, s) }
        } == 0
        return ok ? .ok("Applied \(target).") : .err("Could not write \(target).")
    }
}

// MARK: - 2. SpringBoard file surgery (declarative, like dirtyZero)

struct KexSBFile: Identifiable, Equatable {
    var id: String { name }
    let name: String
    let icon: String
    let path: String
    /// "zero" wipes the page, "backup" keeps a restorable copy first.
    let mode: Mode
    enum Mode: String { case zero, backup }
}

enum KexSBFiles {

    static let catalog: [KexSBFile] = [
        KexSBFile(name: "Clear Dock Blur", icon: "dock.rectangle",
                  path: "/System/Library/PrivateFrameworks/CoreMaterial.framework/dockDark.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear Folder Blur", icon: "folder",
                  path: "/System/Library/PrivateFrameworks/SpringBoardHome.framework/folderDark.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear Library Search BG", icon: "magnifyingglass",
                  path: "/System/Library/PrivateFrameworks/SpringBoardHome.framework/homeScreenOverlay.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear Widget Stack BG", icon: "square.text.square",
                  path: "/System/Library/PrivateFrameworks/SpringBoardHome.framework/stackConfigurationBackground.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear App Switcher Backdrop", icon: "switch.programmable",
                  path: "/System/Library/PrivateFrameworks/SpringBoard.framework/homeScreenBackdrop-switcher.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear App Open Backdrop", icon: "arrow.up.forward.app",
                  path: "/System/Library/PrivateFrameworks/SpringBoard.framework/homeScreenBackdrop-application.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear Platter Stroke", icon: "platter.filled.top.iphone",
                  path: "/System/Library/PrivateFrameworks/CoreMaterial.framework/platters.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear Touch Background", icon: "hand.tap",
                  path: "/System/Library/PrivateFrameworks/CoreMaterial.framework/platformContentDark.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Clear Chrome Background", icon: "text.rectangle.page",
                  path: "/System/Library/PrivateFrameworks/CoreMaterial.framework/platformChromeDark.materialrecipe",
                  mode: .zero),
        KexSBFile(name: "Disable Emoji Font", icon: "circle.slash",
                  path: "/System/Library/Fonts/CoreAddition/AppleColorEmoji-160px.ttc",
                  mode: .backup),
        KexSBFile(name: "Break System Font", icon: "text.badge.xmark",
                  path: "/System/Library/Fonts/Core/SFUI.ttf",
                  mode: .backup),
        KexSBFile(name: "Break Lock Screen Clock", icon: "clock",
                  path: "/System/Library/Fonts/Core/ADTNumeric.ttc",
                  mode: .backup),
    ]
}

// MARK: - 3. Backup / restore journal

struct KexBackupEntry: Identifiable, Codable {
    var id: String { path }
    let path: String
    let backupPath: String
    let originalSize: Int
    let date: Date
}

enum KexJournal {

    private static let key = "kex.backup.journal"

    static func load() -> [KexBackupEntry] {
        guard let data = UserDefaults.standard.data(forKey: key),
              let list = try? JSONDecoder().decode([KexBackupEntry].self, from: data) else {
            return []
        }
        return list
    }

    private static func save(_ list: [KexBackupEntry]) {
        if let data = try? JSONEncoder().encode(list) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }

    /// Back up a system file into Documents before touching it.
    static func backup(_ path: String) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }

        let docs = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first ?? NSTemporaryDirectory()
        let safe = path.replacingOccurrences(of: "/", with: "_")
        let dest = docs + "/kex_backup_" + safe

        guard FileManager.default.copyItem(atPath: path, toPath: dest) else {
            return .err("Could not copy \(path) to the backup location.")
        }

        let size = (try? FileManager.default.attributesOfItem(atPath: path)[.size] as? Int) ?? 0
        var list = load()
        list.removeAll { $0.path == path }
        list.append(KexBackupEntry(path: path, backupPath: dest,
                                   originalSize: size, date: Date()))
        save(list)
        return .ok("Backed up \(path) (\(size) bytes).")
    }

    /// Restore a file from its journal entry.
    static func restore(_ path: String) -> KexResult {
        guard let entry = load().first(where: { $0.path == path }) else {
            return .err("No backup found for \(path).")
        }
        guard FileManager.default.fileExists(atPath: entry.backupPath) else {
            return .err("The backup file is gone.")
        }
        let ok = path.withCString { t in
            entry.backupPath.withCString { s in vfs_overwritefile(t, s) }
        } == 0
        if ok {
            var list = load()
            list.removeAll { $0.path == path }
            save(list)
            lara_flush_cfprefsd()
            return .ok("Restored \(path).")
        }
        return .err("Restore failed for \(path).")
    }

    static func entryCount() -> Int { load().count }

    static func clear() {
        for e in load() { try? FileManager.default.removeItem(atPath: e.backupPath) }
        save([])
    }
}

// MARK: - 4. Device / exploit diagnostics

enum KexDiag {

    struct Info {
        var machine: String
        var build: String
        var kernelUUID: String
        var profileReady: Bool
        var vaBits: UInt32
        var wideVA: Bool
        var aneSubtype: UInt32
        var slide: UInt64
        var kernelBase: UInt64
        var loadCount: Int
        var carrierActive: Bool
        var profileSource: String
    }

    static func info() -> Info {
        var i = Info(machine: "", build: "", kernelUUID: "", profileReady: false,
                     vaBits: 0, wideVA: false, aneSubtype: 0, slide: 0, kernelBase: 0,
                     loadCount: 0, carrierActive: false, profileSource: "")

        i.machine = String(cString: lara_profile_current_machine())
        i.build = String(cString: lara_profile_current_build())
        i.kernelUUID = String(cString: lara_profile_current_kernel_uuid())
        i.profileReady = lara_profile_ready()
        i.profileSource = String(cString: lara_profile_selected_source())
        i.vaBits = lara_profile_va_bits()
        i.wideVA = lara_profile_is_wide_va()
        i.aneSubtype = gProfileExtra.hwx_cpusubtype
        i.slide = ds_get_kernel_slide()
        i.kernelBase = ds_get_kernel_base()
        i.loadCount = ds_krw_load_count()
        i.carrierActive = krw_stable_carrier_active() == 1
        return i
    }

    /// Short human-readable summary used on the dashboard.
    static func summary() -> [String] {
        let i = info()
        var lines = [String]()
        lines.append(LF("%@ · %@ · %@", i.machine, i.build, i.profileSource))
        lines.append(LF("VA %d-bit %@ · ANE subtype %u", i.vaBits, i.wideVA ? "wide" : "classic", i.aneSubtype))
        if i.kernelBase != 0 {
            lines.append(LF("slide 0x%llx · base 0x%llx", i.slide, i.kernelBase))
        }
        lines.append(LF("ANE model loads: %d", i.loadCount))
        lines.append(LF("socket carrier: %@", i.carrierActive ? "active" : "inactive"))
        return lines
    }
}

// MARK: - 5. Quick "panic-free" state saver

enum KexSnapshot {

    struct Snap {
        var extCount: Int
        var procCount: Int
        var threadCount: Int
        var escaped: Bool
        var timestamp: Date
    }

    static func take() -> Snap? {
        guard Kex.isReady else { return nil }
        return Snap(extCount: Kex.extensions().count,
                    procCount: Kex.totalProcesses(),
                    threadCount: Kex.threads(of: Kex.taskAddr, max: 1024).count,
                    escaped: KexSandbox.isEscaped(),
                    timestamp: Date())
    }

    static func diff(_ a: Snap, _ b: Snap) -> [String] {
        var out = [String]()
        if a.extCount != b.extCount {
            out.append(LF("sandbox extensions: %d → %d", a.extCount, b.extCount))
        }
        if a.procCount != b.procCount {
            out.append(LF("processes: %d → %d", a.procCount, b.procCount))
        }
        if a.threadCount != b.threadCount {
            out.append(LF("our threads: %d → %d", a.threadCount, b.threadCount))
        }
        if a.escaped != b.escaped {
            out.append(LF("escaped: %@ → %@", a.escaped ? "yes" : "no", b.escaped ? "yes" : "no"))
        }
        if out.isEmpty { out.append(L("No change.")) }
        return out
    }
}
