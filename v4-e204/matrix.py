#!/usr/bin/env python3
"""Synthetic HTTP matrix for the V4-E204 AddValidation constructor-cache lab."""

import json
import urllib.error
import urllib.request


def request(base, method, path, payload=None, caller=None):
    headers = {}
    data = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if caller:
        headers["X-Caller-Id"] = caller
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def run_matrix(base, repair):
    passed = 0
    failed = 0

    def check(name, condition):
        nonlocal passed, failed
        verdict = "PASS" if condition else "FAIL"
        if condition:
            passed += 1
        else:
            failed += 1
        print(f"CHECK {name}: {verdict}")

    def req(label, method, path, payload=None, caller=None):
        status, body = request(base, method, path, payload=payload, caller=caller)
        shown = json.dumps(payload, separators=(",", ":")) if payload is not None else "-"
        print(
            f"{label} :: {method} {path} caller={caller or '-'} body={shown} "
            f"-> {status} | {body.strip()}"
        )
        return status, body

    status, body = req("version", "GET", "/version")
    check("version-200", status == 200)
    check("version-repair-flag", f"repair={repair}" in body)

    status, body = req("reflect", "GET", "/reflect")
    check("reflect-200", status == 200)
    check("reflect-shows-private-json-ctor", "CTOR (role) access=private jsonCtor=True" in body)
    check("reflect-shows-private-only-type", "TYPE PrivateOnlyJsonAllowed" in body)
    private_only_block = (
        body.split("TYPE PrivateOnlyJsonAllowed", 1)[1].split("TYPE ", 1)[0]
        if "TYPE PrivateOnlyJsonAllowed" in body
        else ""
    )
    check("private-only-zero-public-constructors", "access=public" not in private_only_block)
    private_public_block = (
        body.split("TYPE PrivateJsonAllowed", 1)[1].split("TYPE ", 1)[0]
        if "TYPE PrivateJsonAllowed" in body
        else ""
    )
    check("private-public-one-public-constructor", private_public_block.count("access=public") == 1)

    status, _ = req("unauthenticated-admin", "GET", "/admin/secret")
    check("unauthenticated-admin-401", status == 401)
    status, _ = req("unauthenticated-me", "GET", "/me")
    check("unauthenticated-me-401", status == 401)

    status, body = req("reset", "POST", "/reset")
    check("reset-200", status == 200)

    status, body = req("pre-escalation-me", "GET", "/me", caller="alice")
    check("pre-escalation-member", status == 200 and "store_role=member" in body)

    status, _ = req("pre-escalation-admin-secret", "GET", "/admin/secret", caller="alice")
    check("pre-escalation-admin-secret-403", status == 403)

    def arm(
        name,
        path,
        payload,
        expected_status,
        expected_store,
        expected_secret,
        expected_body_contains=None,
    ):
        status, _ = req(f"{name}-reset", "POST", "/reset")
        check(f"{name}-reset", status == 200)

        status, body = req(f"{name}-post", "POST", path, payload=payload, caller="alice")
        check(f"{name}-post-status", status == expected_status)
        if expected_body_contains is not None:
            check(f"{name}-body", expected_body_contains in body)

        status, body = req(f"{name}-me", "GET", "/me", caller="alice")
        check(f"{name}-me-store-{expected_store}", status == 200 and f"store_role={expected_store}" in body)

        if expected_store == "admin":
            status, body = req(f"{name}-state", "GET", "/state")
            check(f"{name}-state-role", status == 200 and "alice=admin" in body)

        status, body = req(f"{name}-admin-secret", "GET", "/admin/secret", caller="alice")
        check(f"{name}-admin-secret-{expected_secret}", status == expected_secret)
        if expected_secret == 200:
            check(f"{name}-admin-secret-canary", "ADMIN_SECRET=V4E204-ADMIN-ONLY-CANARY" in body)

    hostile_status = 400 if repair else 200
    hostile_store = "member" if repair else "admin"
    hostile_secret = 403 if repair else 200

    arm(
        "explicit-multictor-hostile",
        "/me/role/explicit",
        {"role": "admin"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm(
        "explicit-after-hostile",
        "/me/role/explicit-after",
        {"role": "admin"},
        400,
        "member",
        403,
    )
    arm(
        "plain-allowed-hostile",
        "/me/role/plain",
        {"role": "admin"},
        400,
        "member",
        403,
    )
    arm(
        "private-public-hostile",
        "/me/role/private-public",
        {"role": "admin"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm(
        "private-only-hostile",
        "/me/role/private-only",
        {"role": "admin"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm(
        "public-json-only-control",
        "/me/role/public-json",
        {"role": "admin"},
        400,
        "member",
        403,
    )
    arm(
        "private-json-propattr-control",
        "/me/role/private-propattr",
        {"role": "admin"},
        400,
        "member",
        403,
    )
    account_hostile = {"role": "admin", "age": 5, "code": "X", "name": ""}
    arm(
        "account-multi-hostile",
        "/me/role/account",
        account_hostile,
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm(
        "account-natural-hostile",
        "/me/role/account-natural",
        account_hostile,
        400,
        "member",
        403,
    )
    arm(
        "account-propattr-hostile",
        "/me/role/account-propattr",
        account_hostile,
        400,
        "member",
        403,
    )

    arm(
        "explicit-legit-member",
        "/me/role/explicit",
        {"role": "member"},
        200,
        "member",
        403,
    )
    arm(
        "private-public-legit-viewer",
        "/me/role/private-public",
        {"role": "viewer"},
        200,
        "viewer",
        403,
    )
    arm(
        "private-only-legit-viewer",
        "/me/role/private-only",
        {"role": "viewer"},
        200,
        "viewer",
        403,
    )
    arm(
        "account-legit",
        "/me/role/account",
        {"role": "viewer", "age": 50, "code": "abcd", "name": "Alice"},
        200,
        "viewer",
        403,
    )

    print(f"SUMMARY mode={'repair' if repair else 'norepair'} passed={passed} failed={failed}")
    return passed, failed
