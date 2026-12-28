#!/usr/bin/env python3
"""Print a compact summary of one or more EOP-512 R1 result files."""
import glob
import json
import sys

KEYS = [
    "callback_302_admin", "callback_302_denied", "callback_500", "auth_cookie_set",
    "app_me_200", "admin_secret_200", "hardened_200", "hardened_403",
    "tickets_200", "note_201", "refund_200", "apikey_201", "export_with_new_key_200",
]


def main():
    paths = sys.argv[1:] or glob.glob("evidence/results-*.json")
    for path in sorted(paths):
        r = json.load(open(path))
        env = r["app_env"]
        print(f"ENV {path} framework={env.get('framework')} twitter={env.get('twitterAssemblyVersion')} sha={env.get('twitterAssemblySha256')} os={env.get('os')}")
        for arm, a in r["arms"].items():
            c = a["counts"]
            row = " ".join(f"{k}={c[k]}" for k in KEYS)
            ev = r.get("event_metrics", {}).get(arm, {})
            print(f"ARM {arm} n={r['iterations_per_arm']} {row} events={ev}")
        for arm, c in r.get("restart", {}).items():
            print(f"RESTART {arm} cookies={c['cookie_attempts']} me={c['restart_me_200']} secret={c['restart_admin_secret_200']} hard403={c['restart_hardened_403']} keys={c['key_attempts']} export={c['restart_export_200']}")
    print("SUMMARY-DONE")


if __name__ == "__main__":
    main()
