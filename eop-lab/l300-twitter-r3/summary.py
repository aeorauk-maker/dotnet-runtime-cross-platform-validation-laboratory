#!/usr/bin/env python3
"""Print a compact summary of one or more EOP-512 R3 result files."""
import glob
import json
import sys

ARM_KEYS = [
    "callback_302_admin", "callback_302_denied", "callback_403", "callback_404", "callback_500",
    "auth_cookie_set", "validated_cookie_set", "app_me_200", "admin_secret_200",
    "hardened_200", "hardened_403", "role_200", "role_403", "validate_200", "validate_401",
    "idpolicy_200", "idpolicy_403", "both_200", "both_401",
    "tickets_200", "note_201", "refund_200", "apikey_201", "export_with_new_key_200",
    "ticket_create_a_201", "cookie_delete_200", "ticket_create_b_201",
    "key_mint_201", "chained_export_200", "key_delete_200", "email_claim",
    "localadmin_create_201", "localadmin_login_200",
]
PHASE_KEYS = ["me_200", "me_401", "secret_200", "tickets_200", "role_403", "hardened_403",
              "export_200", "validate_200", "validate_401", "localadmin_login_200"]


def main():
    paths = sys.argv[1:] or glob.glob("evidence/results-*.json")
    for path in sorted(paths):
        r = json.load(open(path))
        env = r["app_env"]
        print(f"ENV {path} framework={env.get('framework')} twitter={env.get('twitterAssemblyVersion')} "
              f"sha={env.get('twitterAssemblySha256')} os={env.get('os')}")
        for arm, a in r["arms"].items():
            c = a["counts"]
            row = " ".join(f"{k}={c.get(k, 0)}" for k in ARM_KEYS)
            ev = r.get("event_metrics_phase1", {}).get(arm, {})
            print(f"ARM {arm} n={r['iterations_per_arm']} {row} events={ev}")
        print("TAKEOVER", json.dumps(r.get("takeover", {}), sort_keys=True))
        print("SPECIAL-CREDS", json.dumps(r.get("special_credentials", {}), sort_keys=True))
        for label, key in (("HARDEN-NEW-A", "hardened_new_signin_instance_a"),
                           ("HARDEN-NEW-B", "hardened_new_signin_instance_b"),
                           ("HARDEN-NEW-C-FRESHKEYS", "hardened_new_signin_instance_c")):
            for arm, c in r.get(key, {}).items():
                print(f"{label} {arm} " + " ".join(f"{k}={v}" for k, v in sorted(c.items())))
        for label, key in (("RESTART-A", "restart_hardened_instance_a"),
                           ("CROSS-INSTANCE-B", "cross_instance_hardened_b"),
                           ("FRESHKEYS-C", "freshkeys_instance_c")):
            for arm, c in r.get(key, {}).items():
                if arm == "_special_localadmins":
                    print(f"{label} SPECIAL " + json.dumps(c, sort_keys=True))
                elif c.get("cookie_attempts") or c.get("key_attempts") or c.get("validated_cookie_attempts") or c.get("localadmin_attempts"):
                    print(f"{label} {arm} " + " ".join(f"{k}={c[k]}" for k in c))
        print("STATE-TAKEOVER", json.dumps(r.get("state_audit_after_takeover", {}), sort_keys=True))
        print("STATE-A", json.dumps(r.get("state_audit_after_restart_a", {}), sort_keys=True))
        print("STATE-FINAL", json.dumps(r.get("state_audit_final", {}), sort_keys=True))
        print("STATE-FRESHKEYS", json.dumps(r.get("state_audit_freshkeys", {}), sort_keys=True))
    print("SUMMARY-DONE")


if __name__ == "__main__":
    main()
