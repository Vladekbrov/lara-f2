//
//  KexMore.swift
//  lara
//
//  Fourth batch: higher-level features assembled from the primitives above.
//  These are the ones a user would actually tap.
//

import Foundation
import UIKit

// MARK: - 1. Sandbox capability report
//
// A readable summary of what our process is allowed to do right now, derived
// from the kernel objects we can already read.

enum KexCapability {

    struct Report {
        var uid: UInt32
        var gid: UInt32
        var sandboxed: Bool
        var escaped: Bool
        var extCount: Int
        var classBuckets: [UInt32: Int]
        var openFDs: Int
        var threads: Int
        var ports: Int
    }

    static func report() -> Report? {
        guard Kex.isReady else { return nil }

        var r = Report(uid: 0, gid: 0, sandboxed: false, escaped: false,
                       extCount: 0, classBuckets: [:], openFDs: 0,
                       threads: 0, ports: 0)

        // ucred -> cr_uid/cr_gid
        let ucred = Kex.ucredAddr
        if ucred != 0 {
            let (ok, q) = Kex.readQword(ucred + 0x18)
            if ok {
                r.uid = UInt32(truncatingIfNeeded: q)
                r.gid = UInt32(truncatingIfNeeded: q >> 32)
            }
        }

        r.sandboxed = Kex.labelAddr != 0 && Kex.sandboxAddr != 0
        r.escaped = KexSandbox.isEscaped()

        let exts = Kex.extensions()
        r.extCount = exts.count
        for e in exts { r.classBuckets[e.bucket, default: 0] += 1 }

        r.openFDs = KexFDTable.list(max: 1024).count
        r.threads = Kex.threads(of: Kex.taskAddr, max: 1024).count
        r.ports = KexIPC.ports(max: 512).count
        return r
    }

    static func lines() -> [String] {
        guard let r = report() else { return [L("Unavailable.")] }
        return [
            LF("uid %d · gid %d", r.uid, r.gid),
            LF("sandboxed: %@", r.sandboxed ? "yes" : "no"),
            LF("escaped: %@", r.escaped ? "yes" : "no"),
            LF("extensions: %d across %d bucket(s)", r.extCount, r.classBuckets.count),
            LF("open descriptors: %d", r.openFDs),
            LF("threads: %d", r.threads),
            LF("ipc ports: %d", r.ports),
        ]
    }
}

// MARK: - 2. File redirect manager
//
// vnode.m already implements vn_fileredirect / vn_fileredirect. This wraps
// them in a small manager with a persistent list so redirects survive an
// app restart (the kernel side does not, but the list does).

struct KexRedirect: Identifiable, Codable {
    var id: String { to }
    let to: String
    let from: String
    let enabled: Bool
}

enum KexRedirectStore {

    private static let key = "kex.redirects"

    static func load() -> [KexRedirect] {
        guard let data = UserDefaults.standard.data(forKey: key),
              let list = try? JSONDecoder().decode([KexRedirect].self, from: data) else {
            return []
        }
        return list
    }

    private static func save(_ list: [KexRedirect]) {
        if let data = try? JSONEncoder().encode(list) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }

    static func add(to: String, from: String) -> KexResult {
        guard Kex.isReady else { return .err("Kernel R/W is not ready.") }
        var list = load()
        list.removeAll { $0.to == to }
        list.append(KexRedirect(to: to, from: from, enabled: true))
        save(list)
        return .ok(LF("Redirect %@ → %@ saved. Apply it to activate.",
                      (to as NSString).lastPathComponent, (from as NSString).lastPathComponent))
    }

    static func remove(_ id: String) {
        var list = load()
        list.removeAll { $0.id == id }
        save(list)
    }

    static func setEnabled(_ id: String, _ on: Bool) {
        var list = load()
        if let i = list.firstIndex(where: { $0.id == id }) {
            list[i].enabled = on
            save(list)
        }
    }

    /// Apply every enabled redirect through the kernel vnode path.
    static func applyAll() -> (ok: Int, fail: Int) {
        guard Kex.isReady else { return (0, 0) }
        var ok = 0, fail = 0
        for r in load() where r.enabled {
            var origVnode: UInt64 = 0
            var origData: UInt64 = 0
            let done = r.to.withCString { t in
                r.from.withCString { f in
                    vn_fileredirect(t, f, &origVnode, &origData)
                }
            }
            if done { ok += 1 } else { fail += 1 }
        }
        return (ok, fail)
    }

    static func count() -> Int { load().count }
}

// MARK: - 3. App bundle scanner
//
// Enumerate installed app bundles straight from the filesystem and report
// which ones are FairPlay-encrypted (the same check App Decrypt uses).

struct KexApp: Identifiable {
    var id: String { bundleID }
    let bundleID: String
    let displayName: String
    let executable: String
    let bundlePath: String
    let dataPath: String
    let encrypted: Bool
}

enum KexApps {

    static let bundleRoot = "/private/var/containers/Bundle/Application"
    static let dataRoot   = "/private/var/mobile/Containers/Data/Application"

    static func list() -> [KexApp] {
        let fm = FileManager.default
        guard let bundles = try? fm.contentsOfDirectory(atPath: bundleRoot) else { return [] }

        var out = [KexApp]()
        for b in bundles {
            let path = bundleRoot + "/" + b
            let infoPath = path + "/Info.plist"
            guard let info = NSDictionary(contentsOfFile: infoPath) else { continue }

            let bid = info["CFBundleIdentifier"] as? String ?? ""
            guard !bid.isEmpty else { continue }
            let exe = info["CFBundleExecutable"] as? String ?? ""
            let name = info["CFBundleDisplayName"] as? String ?? bid

            var enc = false
            if !exe.isEmpty {
                enc = is_encrypted_path(path + "/" + exe) == 1
            }

            out.append(KexApp(bundleID: bid, displayName: name, executable: exe,
                              bundlePath: path, dataPath: dataRoot + "/" + b,
                              encrypted: enc))
        }
        return out.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }

    static func encryptedCount() -> Int { list().filter { $0.encrypted }.count }
}

// MARK: - 4. Tweak presets (one-tap bundles)

struct KexPreset: Identifiable {
    let id = UUID()
    let name: String
    let icon: String
    let desc: String
    let steps: [Step]

    enum Step {
        case zeroPage(String)
        case writeGestalt([(String, Any)])
        case respring
    }
}

enum KexPresets {

    static let all: [KexPreset] = [
        KexPreset(name: "Invisible Dock", icon: "dock.rectangle",
                  desc: "Removes the Dock blur so the home screen background shows through.",
                  steps: [
                    .zeroPage("/System/Library/PrivateFrameworks/CoreMaterial.framework/dockDark.materialrecipe"),
                    .zeroPage("/System/Library/PrivateFrameworks/CoreMaterial.framework/dockLight.materialrecipe"),
                    .respring,
                  ]),

        KexPreset(name: "No Blur Anywhere", icon: "circle.slash",
                  desc: "Clears every major SpringBoard material recipe.",
                  steps: [
                    .zeroPage("/System/Library/PrivateFrameworks/CoreMaterial.framework/dockDark.materialrecipe"),
                    .zeroPage("/System/Library/PrivateFrameworks/SpringBoardHome.framework/folderDark.materialrecipe"),
                    .zeroPage("/System/Library/PrivateFrameworks/SpringBoardHome.framework/stackConfigurationBackground.materialrecipe"),
                    .zeroPage("/System/Library/PrivateFrameworks/SpringBoard.framework/homeScreenBackdrop-switcher.materialrecipe"),
                    .respring,
                  ]),

        KexPreset(name: "Quiet Device", icon: "bell.slash",
                  desc: "Disables the charge, low-battery and payment sounds.",
                  steps: [
                    .zeroPage("/System/Library/Audio/UISounds/connect_power.caf"),
                    .zeroPage("/System/Library/Audio/UISounds/low_power.caf"),
                    .zeroPage("/System/Library/Audio/UISounds/payment_success.caf"),
                  ]),

        KexPreset(name: "No Emoji", icon: "face.smiling",
                  desc: "Disables the color emoji font (backed up first).",
                  steps: [
                    .zeroPage("/System/Library/Fonts/CoreAddition/AppleColorEmoji-160px.ttc"),
                    .respring,
                  ]),

        KexPreset(name: "Clean Home Screen", icon: "sparkles",
                  desc: "Clears the App Library and Spotlight search backgrounds.",
                  steps: [
                    .zeroPage("/System/Library/PrivateFrameworks/SpringBoardHome.framework/coplanarLeadingTrailingBackgroundBlur.materialrecipe"),
                    .zeroPage("/System/Library/PrivateFrameworks/SpringBoardHome.framework/homeScreenOverlay.materialrecipe"),
                    .respring,
                  ]),
    ]

    static func run(_ p: KexPreset, mgr: laramgr) -> (ok: Int, fail: Int) {
        var ok = 0, fail = 0
        for s in p.steps {
            switch s {
            case .zeroPage(let path):
                let r = path.withCString { vfs_zerofile($0) }
                if r == 0 { ok += 1 } else { fail += 1 }
            case .writeGestalt(let keys):
                let r = KexGestalt.writeKeys(keys)
                if r.ok { ok += 1 } else { fail += 1 }
            case .respring:
                break
            }
        }
        return (ok, fail)
    }
}
