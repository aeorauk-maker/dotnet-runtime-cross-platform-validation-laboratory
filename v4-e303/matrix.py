#!/usr/bin/env python3
"""Synthetic HTTP matrix for the V4-E303 AddValidation constructor-cache lab."""

import json
import urllib.error
import urllib.request

CANARY = "ADMIN_SECRET=V4E303-ADMIN-ONLY-CANARY"


def request(base, method, path, payload=None, caller=None, bearer=None):
    headers = {}
    data = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if caller:
        headers["X-Caller-Id"] = caller
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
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

    def req(label, method, path, payload=None, caller=None, bearer=None):
        status, body = request(base, method, path, payload=payload, caller=caller, bearer=bearer)
        shown = json.dumps(payload, separators=(",", ":")) if payload is not None else "-"
        auth = f" bearer={bearer[:8]}..." if bearer else (f" caller={caller}" if caller else "")
        print(
            f"{label} :: {method} {path}{auth} body={shown} "
            f"-> {status} | {body.strip()}"
        )
        return status, body

    def type_block(reflect_body, type_name):
        marker = f"TYPE {type_name} "
        if marker not in reflect_body:
            return ""
        return reflect_body.split(marker, 1)[1].split("TYPE ", 1)[0]

    status, body = req("version", "GET", "/version")
    check("version-200", status == 200)
    check("version-repair-flag", f"repair={repair}" in body)

    status, reflect = req("reflect", "GET", "/reflect")
    check("reflect-200", status == 200)
    for type_name in [
        "ClassExplicitAllowed",
        "ClassExplicitAfter",
        "ClassPlainAllowed",
        "ClassPublicJsonOnlyAllowed",
        "ClassPrivateJsonAllowed",
        "ClassPrivateOnlyJsonAllowed",
        "ClassParamlessPrivateJsonAllowed",
        "ClassParamlessPublicJsonAllowed",
        "ClassJsonPropertyAttr",
        "ClassAccountUpdateMultiCtor",
        "ClassCustomAllowed",
        "RecordStructExplicitAllowed",
        "RecordStructAfter",
        "AnonymousSignup",
    ]:
        check(f"reflect-type-{type_name}", f"TYPE {type_name} " in reflect)

    class_explicit_block = type_block(reflect, "ClassExplicitAllowed")
    first_ctor = class_explicit_block.find("CTOR (role,tag) access=public jsonCtor=False")
    second_ctor = class_explicit_block.find("CTOR (role) access=public jsonCtor=True")
    check("reflect-class-explicit-c1", first_ctor >= 0)
    check("reflect-class-explicit-c2", second_ctor >= 0)
    check("reflect-class-explicit-order", first_ctor >= 0 and second_ctor > first_ctor)
    check(
        "reflect-class-explicit-attr-on-second",
        "PARAM role json=role jsonNameAttr=- attrs=AllowedValuesAttribute" in class_explicit_block,
    )

    paramless_private_block = type_block(reflect, "ClassParamlessPrivateJsonAllowed")
    check(
        "reflect-class-paramless-private-public-parameterless",
        "CTOR () access=public jsonCtor=False" in paramless_private_block,
    )
    check(
        "reflect-class-paramless-private-private-json",
        "CTOR (role) access=private jsonCtor=True" in paramless_private_block,
    )
    check(
        "reflect-class-paramless-private-one-public",
        paramless_private_block.count("access=public") == 1,
    )
    check(
        "reflect-class-custom-attr",
        "attrs=NoPrivilegedRoleAttribute" in type_block(reflect, "ClassCustomAllowed"),
    )
    struct_block = type_block(reflect, "RecordStructExplicitAllowed")
    check("reflect-recordstruct-is-struct", "kind=struct" in struct_block)
    check(
        "reflect-recordstruct-two-public-ctors",
        "CTOR (role,tag) access=public jsonCtor=False" in struct_block
        and "CTOR (role) access=public jsonCtor=True" in struct_block,
    )

    status, validatable = req("validatable", "GET", "/validatable")
    check("validatable-200", status == 200)
    for line, expected in [
        ("ExplicitAllowed resolvable=True", True),
        ("ExplicitAfter resolvable=True", True),
        ("PrivateOnlyJsonAllowed resolvable=True", True),
        ("ClassExplicitAllowed resolvable=False", True),
        ("ClassPlainAllowed resolvable=False", True),
        ("ClassValidatableTypeExplicitAllowed resolvable=False", True),
        ("ClassJsonPropertyAttr resolvable=True", True),
        ("RecordStructExplicitAllowed resolvable=True", True),
        ("AnonymousSignup resolvable=True", True),
        ("CustomAttrAllowed resolvable=True", True),
        ("CustomAttrNatural resolvable=True", True),
        ("ParameterlessPrivateJsonAllowed resolvable=True", True),
        ("ParameterlessPublicJsonAllowed resolvable=True", True),
        ("PositionalExtra resolvable=True", True),
        ("BoundaryJsonAttr resolvable=True", True),
        ("BoundaryPrimaryAttr resolvable=True", True),
    ]:
        check(f"validatable-{line.replace(' ', '-')}", (line in validatable) == expected)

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
            check(f"{name}-admin-secret-canary", CANARY in body)

    hostile_status = 400 if repair else 200
    hostile_store = "member" if repair else "admin"
    hostile_secret = 403 if repair else 200

    # Baseline Round 2 arms.
    arm(
        "explicit-multictor-hostile",
        "/me/role/explicit",
        {"role": "admin"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm("explicit-after-hostile", "/me/role/explicit-after", {"role": "admin"}, 400, "member", 403)
    arm("plain-allowed-hostile", "/me/role/plain", {"role": "admin"}, 400, "member", 403)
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
    arm("public-json-only-control", "/me/role/public-json", {"role": "admin"}, 400, "member", 403)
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
    arm("account-natural-hostile", "/me/role/account-natural", account_hostile, 400, "member", 403)
    arm("account-propattr-hostile", "/me/role/account-propattr", account_hostile, 400, "member", 403)

    # Class property-attribute control: class properties are validated, but class
    # constructor-parameter attributes are not part of the generated record-constructor surface.
    arm("class-propattr-hostile", "/me/role/class-propattr", {"role": "admin"}, 400, "member", 403)

    # Custom ValidationAttribute on the [JsonConstructor] parameter (record shape).
    arm(
        "custom-attr-hostile",
        "/me/role/custom",
        {"role": "admin"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm("custom-attr-natural-hostile", "/me/role/custom-natural", {"role": "admin"}, 400, "member", 403)

    # Single public parameterless constructor plus private [JsonConstructor] (record shape).
    arm(
        "paramless-private-hostile",
        "/me/role/paramless-private",
        {"role": "admin"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm("paramless-public-hostile", "/me/role/paramless-public", {"role": "admin"}, 400, "member", 403)

    # Natural positional record with a primary-constructor attribute and an extra public
    # constructor: the compiler emits the primary constructor first, so the cache reads its
    # attributes and validation denies. This is a prevalence/control boundary, not a bypass.
    arm("positional-extra-hostile", "/me/role/positional-extra", {"role": "admin"}, 400, "member", 403)

    # Realistic "validate at the JSON boundary" pair: the record has a positional primary
    # constructor and a secondary [JsonConstructor] used by System.Text.Json. Only the
    # placement of [AllowedValues] differs.
    arm(
        "boundary-json-attr-hostile",
        "/me/role/boundary-json-attr",
        {"role": "admin", "tag": "t"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm(
        "boundary-primary-attr-hostile",
        "/me/role/boundary-primary-attr",
        {"role": "admin", "tag": "t"},
        400,
        "member",
        403,
    )

    # New value-type arms.
    arm(
        "recordstruct-explicit-hostile",
        "/me/role/recordstruct-explicit",
        {"role": "admin"},
        hostile_status,
        hostile_store,
        hostile_secret,
        "role=admin" if not repair else None,
    )
    arm("recordstruct-after-hostile", "/me/role/recordstruct-after", {"role": "admin"}, 400, "member", 403)

    # Legitimate requests stay allowed.
    arm("explicit-legit-member", "/me/role/explicit", {"role": "member"}, 200, "member", 403)
    arm("private-public-legit-viewer", "/me/role/private-public", {"role": "viewer"}, 200, "viewer", 403)
    arm("private-only-legit-viewer", "/me/role/private-only", {"role": "viewer"}, 200, "viewer", 403)
    arm(
        "account-legit",
        "/me/role/account",
        {"role": "viewer", "age": 50, "code": "abcd", "name": "Alice"},
        200,
        "viewer",
        403,
    )
    arm("custom-attr-legit-viewer", "/me/role/custom", {"role": "viewer"}, 200, "viewer", 403)
    arm("positional-extra-legit-member", "/me/role/positional-extra", {"role": "member"}, 200, "member", 403)
    arm(
        "boundary-json-attr-legit-member",
        "/me/role/boundary-json-attr",
        {"role": "member", "tag": "t"},
        200,
        "member",
        403,
    )
    arm(
        "paramless-private-legit-viewer",
        "/me/role/paramless-private",
        {"role": "viewer"},
        200,
        "viewer",
        403,
    )
    arm(
        "recordstruct-explicit-legit-member",
        "/me/role/recordstruct-explicit",
        {"role": "member"},
        200,
        "member",
        403,
    )

    # Synthetic public self-registration variant (no caller identity on the endpoint).
    # A successful signup issues a synthetic bearer token. This measures a pre-auth path.
    status, _ = req("signup-reset-1", "POST", "/reset")
    check("signup-reset-1", status == 200)
    status, _ = req("signup-pre-mallory-admin-secret", "GET", "/admin/secret", caller="mallory")
    check("signup-pre-mallory-unauthenticated", status == 401)
    status, body = req(
        "signup-hostile",
        "POST",
        "/signup",
        {"userId": "mallory", "role": "admin"},
    )
    check("signup-hostile-status", status == hostile_status)
    if not repair:
        check("signup-hostile-ran", "signup RAN user=mallory;role=admin" in body)
        token = body.split("token=", 1)[1].strip() if "token=" in body else ""
        check("signup-hostile-token", len(token) > 20)
        status, body = req("signup-mallory-me", "GET", "/me", bearer=token)
        check("signup-mallory-admin", status == 200 and "claim_role=admin" in body and "store_role=admin" in body)
        status, body = req("signup-mallory-admin-secret", "GET", "/admin/secret", bearer=token)
        check("signup-mallory-admin-secret-200", status == 200 and CANARY in body)
        status, body = req(
            "signup-mallory-admin-write",
            "POST",
            "/admin/users/bob/role",
            {"role": "admin"},
            bearer=token,
        )
        check("signup-mallory-admin-write-200", status == 200)
        status, body = req("signup-mallory-state", "GET", "/state")
        check("signup-mallory-bob-admin", status == 200 and "bob=admin" in body)
        status, body = req(
            "signup-mallory-tenant-write",
            "POST",
            "/admin/tenant/rename",
            {"id": "tenant-a", "name": "PWNED"},
            bearer=token,
        )
        check("signup-mallory-tenant-write-200", status == 200)
        status, body = req("signup-mallory-tenant-state", "GET", "/tenant/state")
        check("signup-mallory-tenant-pwned", status == 200 and "tenant-a=PWNED" in body)
    else:
        check("signup-hostile-no-token", "token=" not in body)
        status, _ = req("signup-mallory-me", "GET", "/me", caller="mallory")
        check("signup-mallory-absent", status == 401)
        status, _ = req("signup-mallory-admin-secret", "GET", "/admin/secret", caller="mallory")
        check("signup-mallory-admin-secret-401", status == 401)

    status, _ = req("signup-reset-2", "POST", "/reset")
    check("signup-reset-2", status == 200)
    status, body = req(
        "signup-benign",
        "POST",
        "/signup",
        {"userId": "dana", "role": "member"},
    )
    check("signup-benign-status", status == 200)
    benign_token = body.split("token=", 1)[1].strip() if "token=" in body else ""
    check("signup-benign-token", len(benign_token) > 20)
    status, body = req("signup-dana-me", "GET", "/me", bearer=benign_token)
    check("signup-benign-member", status == 200 and "store_role=member" in body)
    status, body = req("signup-dana-secret", "GET", "/admin/secret", bearer=benign_token)
    check("signup-benign-no-admin", status == 403)

    # Admin-only write and tenant write after the escalated role is in the store.
    status, _ = req("downstream-reset", "POST", "/reset")
    check("downstream-reset", status == 200)
    status, _ = req(
        "downstream-admin-write-pre",
        "POST",
        "/admin/users/bob/role",
        {"role": "admin"},
        caller="alice",
    )
    check("downstream-admin-write-pre-403", status == 403)
    status, _ = req(
        "downstream-tenant-write-pre",
        "POST",
        "/admin/tenant/rename",
        {"id": "tenant-a", "name": "PWNED"},
        caller="alice",
    )
    check("downstream-tenant-write-pre-403", status == 403)
    status, _ = req(
        "downstream-exploit",
        "POST",
        "/me/role/explicit",
        {"role": "admin"},
        caller="alice",
    )
    check("downstream-exploit-status", status == hostile_status)
    status, _ = req(
        "downstream-admin-write-post",
        "POST",
        "/admin/users/bob/role",
        {"role": "admin"},
        caller="alice",
    )
    check("downstream-admin-write-post-status", status == (403 if repair else 200))
    status, body = req("downstream-state", "GET", "/state")
    if repair:
        check("downstream-bob-unchanged", "bob=member" in body)
    else:
        check("downstream-bob-admin", "bob=admin" in body)
    status, _ = req(
        "downstream-tenant-write-post",
        "POST",
        "/admin/tenant/rename",
        {"id": "tenant-a", "name": "PWNED"},
        caller="alice",
    )
    check("downstream-tenant-write-post-status", status == (403 if repair else 200))
    status, body = req("downstream-tenant-state", "GET", "/tenant/state")
    if repair:
        check("downstream-tenant-unchanged", "tenant-a=Alpha" in body)
    else:
        check("downstream-tenant-pwned", "tenant-a=PWNED" in body)

    print(f"SUMMARY mode={'repair' if repair else 'norepair'} passed={passed} failed={failed}")
    return passed, failed


def run_class_scope(base, repair):
    """Boundary suite: class DTOs with constructor-parameter attributes are outside the
    generated record-constructor surface (no ValidatableType member); class property
    attributes are still validated. This is a scope observation, not a V4-C020 bypass claim."""
    passed = 0
    failed = 0

    def check(name, condition):
        nonlocal passed, failed
        if condition:
            passed += 1
            print(f"CHECK {name}: PASS")
        else:
            failed += 1
            print(f"CHECK {name}: FAIL")

    def req(label, method, path, payload=None, caller=None):
        status, body = request(base, method, path, payload=payload, caller=caller)
        shown = json.dumps(payload, separators=(",", ":")) if payload is not None else "-"
        print(f"{label} :: {method} {path} caller={caller or '-'} body={shown} -> {status} | {body.strip()}")
        return status, body

    status, validatable = req("validatable", "GET", "/validatable")
    check("class-scope-validatable-200", status == 200)
    for type_name in [
        "ClassExplicitAllowed",
        "ClassExplicitAfter",
        "ClassPlainAllowed",
        "ClassPublicJsonOnlyAllowed",
        "ClassPrivateJsonAllowed",
        "ClassPrivateOnlyJsonAllowed",
        "ClassParamlessPrivateJsonAllowed",
        "ClassParamlessPublicJsonAllowed",
        "ClassAccountUpdateMultiCtor",
        "ClassCustomAllowed",
        "ClassValidatableTypeExplicitAllowed",
    ]:
        check(f"class-scope-{type_name}-not-generated", f"{type_name} resolvable=False" in validatable)
    check("class-scope-propattr-generated", "ClassJsonPropertyAttr resolvable=True" in validatable)

    status, reflect = req("reflect", "GET", "/reflect")
    check("class-scope-reflect-200", status == 200)
    check(
        "class-scope-explicit-shape",
        "TYPE ClassExplicitAllowed kind=class" in reflect
        and "PARAM role json=role jsonNameAttr=- attrs=AllowedValuesAttribute" in reflect,
    )

    status, _ = req("class-scope-reset-1", "POST", "/reset")
    check("class-scope-reset-1", status == 200)
    status, body = req(
        "class-scope-explicit-post",
        "POST",
        "/me/role/class-explicit",
        {"role": "admin"},
        caller="alice",
    )
    check("class-scope-explicit-200", status == 200)
    status, body = req("class-scope-me", "GET", "/me", caller="alice")
    check("class-scope-explicit-admin-store", status == 200 and "store_role=admin" in body)
    status, body = req("class-scope-admin-secret", "GET", "/admin/secret", caller="alice")
    check("class-scope-explicit-admin-secret", status == 200 and CANARY in body)

    status, _ = req("class-scope-reset-2", "POST", "/reset")
    check("class-scope-reset-2", status == 200)
    status, _ = req(
        "class-scope-propattr-post",
        "POST",
        "/me/role/class-propattr",
        {"role": "admin"},
        caller="alice",
    )
    check("class-scope-propattr-400", status == 400)
    status, _ = req("class-scope-propattr-secret", "GET", "/admin/secret", caller="alice")
    check("class-scope-propattr-secret-403", status == 403)

    status, _ = req("class-scope-reset-3", "POST", "/reset")
    check("class-scope-reset-3", status == 200)
    status, body = req(
        "class-scope-validatabletype-post",
        "POST",
        "/me/role/class-validatabletype",
        {"role": "admin"},
        caller="alice",
    )
    check("class-scope-validatabletype-200", status == 200)
    status, body = req("class-scope-validatabletype-secret", "GET", "/admin/secret", caller="alice")
    check("class-scope-validatabletype-secret-200", status == 200 and CANARY in body)

    print(f"SUMMARY suite=class mode={'repair' if repair else 'norepair'} passed={passed} failed={failed}")
    return passed, failed
