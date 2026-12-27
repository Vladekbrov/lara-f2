//
//  CHBetaAlert.m
//  lara-f2 — suppress the iOS beta-expired nag alert
//
//  The alert is shown by SpringBoard's SBDeveloperBuildExpirationTrigger
//  (SBIconController on older iOS). Replace the trigger method with
//  -[NSObject isProxy] (a harmless NO-returning IMP) so it runs to completion
//  without presenting the alert. Runtime-only; a respring/reboot restores stock.
//

#import "CHome.h"
#import "CHInternal.h"
#import <Foundation/Foundation.h>
#import <stdio.h>

static const char *const kCHBetaAlertSelector =
    "showDeveloperBuildExpirationAlertIfNecessaryFromLockscreen:toLauncher:";

static const char *const kCHBetaAlertClasses[] = {
    "SBDeveloperBuildExpirationTrigger",
    "SBIconController",
    NULL
};

static uint64_t ch_beta_false_imp(void)
{
    uint64_t NSObject = r_class("NSObject");
    uint64_t selIsProxy = r_sel("isProxy");
    if (!r_is_objc_ptr(NSObject) || !selIsProxy) return 0;
    uint64_t method = r_dlsym_call(R_TIMEOUT, "class_getInstanceMethod",
                                   NSObject, selIsProxy, 0, 0, 0, 0, 0, 0);
    if (!method) return 0;
    return r_dlsym_call(R_TIMEOUT, "method_getImplementation",
                        method, 0, 0, 0, 0, 0, 0, 0);
}

static uint64_t ch_beta_method_for_class(const char *className)
{
    uint64_t cls = r_class(className);
    if (!r_is_objc_ptr(cls)) return 0;
    uint64_t sel = r_sel(kCHBetaAlertSelector);
    if (!sel) return 0;
    return r_dlsym_call(R_TIMEOUT, "class_getInstanceMethod",
                        cls, sel, 0, 0, 0, 0, 0, 0);
}

bool ch_disable_beta_expiration_alert(void)
{
    uint64_t falseIMP = ch_beta_false_imp();
    if (!falseIMP) {
        ch_logf("[BETA] unable to resolve NSObject.isProxy IMP\n");
        return false;
    }
    uint64_t sel = r_sel(kCHBetaAlertSelector);
    if (!sel) {
        ch_logf("[BETA] selector unavailable: %s\n", kCHBetaAlertSelector);
        return false;
    }

    int seenClasses = 0, seenMethods = 0, hooked = 0;
    for (int i = 0; kCHBetaAlertClasses[i]; i++) {
        const char *name = kCHBetaAlertClasses[i];
        uint64_t cls = r_class(name);
        if (!r_is_objc_ptr(cls)) {
            ch_logf("[BETA] class %s not found in SpringBoard\n", name);
            continue;
        }
        seenClasses++;
        uint64_t method = ch_beta_method_for_class(name);
        if (!method) {
            ch_logf("[BETA] class %s lacks %s\n", name, kCHBetaAlertSelector);
            continue;
        }
        seenMethods++;
        uint64_t curIMP = r_dlsym_call(R_TIMEOUT, "method_getImplementation",
                                       method, 0, 0, 0, 0, 0, 0, 0);
        if (curIMP == falseIMP) {
            ch_logf("[BETA] %s already hooked\n", name);
            hooked++;
            continue;
        }
        uint64_t oldIMP = r_dlsym_call(R_TIMEOUT, "method_setImplementation",
                                       method, falseIMP, 0, 0, 0, 0, 0, 0);
        if (oldIMP) {
            hooked++;
            ch_logf("[BETA] hooked %s.%s oldIMP=0x%llx -> 0x%llx\n",
                    name, kCHBetaAlertSelector,
                    (unsigned long long)oldIMP, (unsigned long long)falseIMP);
        } else {
            ch_logf("[BETA] method_setImplementation failed for %s\n", name);
        }
    }

    ch_logf("[BETA] result classes=%d methods=%d hooked=%d\n",
            seenClasses, seenMethods, hooked);
    return hooked > 0;
}

// 1 = hooked, 0 = class/method present but not hooked, -1 = unavailable.
int ch_beta_expiration_alert_status(void)
{
    uint64_t falseIMP = ch_beta_false_imp();
    if (!falseIMP || !r_sel(kCHBetaAlertSelector)) return -1;
    int seenMethods = 0, hooked = 0;
    for (int i = 0; kCHBetaAlertClasses[i]; i++) {
        uint64_t method = ch_beta_method_for_class(kCHBetaAlertClasses[i]);
        if (!method) continue;
        seenMethods++;
        uint64_t curIMP = r_dlsym_call(R_TIMEOUT, "method_getImplementation",
                                       method, 0, 0, 0, 0, 0, 0, 0);
        if (curIMP == falseIMP) hooked++;
    }
    if (hooked > 0) return 1;
    return seenMethods > 0 ? 0 : -1;
}
