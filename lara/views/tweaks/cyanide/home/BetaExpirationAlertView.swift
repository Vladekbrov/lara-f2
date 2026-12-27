//
//  BetaExpirationAlertView.swift
//  lara-f2 — disable the iOS beta-expired nag alert in SpringBoard
//

import SwiftUI

struct BetaExpirationAlertView: View {
    @ObservedObject var mgr: laramgr
    @State private var running = false
    @State private var status = ""

    var body: some View {
        List {
            Section(header: HeaderLabel(text: "Beta Expired Alert", icon: "exclamationmark.triangle"),
                    footer: Text("Suppresses SpringBoard's \"Update your beta\" nag by patching SBDeveloperBuildExpirationTrigger (or SBIconController on older iOS). This is an in-memory patch for the current SpringBoard session: respring or reboot restores stock.")) {
                CyanideHomeRunButton(title: "Disable Beta Expired Alert",
                                     systemImage: "bell.slash",
                                     disabled: !mgr.rcready,
                                     running: running) {
                    apply()
                }
                CyanideHomeRunButton(title: "Check Patch Status",
                                     systemImage: "checkmark.seal",
                                     disabled: !mgr.rcready,
                                     running: running) {
                    check()
                }
            }
            CyanideHomeStatusBanner(text: status)
        }
        .navigationTitle("Beta Expired Alert")
        .onAppear { CyanideHomeRuntime.bootstrap() }
    }

    private func apply() {
        running = true
        status = L("Patching SpringBoard beta alert…")
        CyanideHomeRuntime.runSpringBoard(mgr, name: "Disable Beta Expired Alert") {
            ch_disable_beta_expiration_alert()
        } completion: { ok in
            running = false
            status = ok ? L("Beta alert hook installed for this SpringBoard session. Close the current alert; it should not reappear on unlock.")
                        : L("Patch failed. Check the log: the SpringBoard class or selector may have changed on this iOS build.")
        }
    }

    private func check() {
        running = true
        status = L("Checking beta alert hook…")
        CyanideHomeRuntime.runIntSpringBoard(mgr, name: "Check Beta Alert Patch") {
            Int(ch_beta_expiration_alert_status())
        } completion: { value in
            running = false
            switch value {
            case 1:
                status = L("Patch is active in the current SpringBoard.")
            case 0:
                status = L("Target exists, but the beta alert hook is not installed.")
            default:
                status = L("Target class/selector not found in SpringBoard.")
            }
        }
    }
}
