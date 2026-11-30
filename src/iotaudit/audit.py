"""Audit a kitchen-IoT device inventory against the knowledge base.

Pure functions over a device list — unit-testable, no I/O. Flags outdated/EOL firmware, default
credentials, and unencrypted management services. Complements kitchen-microsegmenter: this finds
the weak devices, that one contains the blast radius.
"""
from .knowledge import MIN_SAFE_FIRMWARE, EOL_MODELS, DEFAULT_CREDS, INSECURE_SERVICES


def _parse_version(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except (ValueError, AttributeError):
        return None


def _f(rule, severity, device, message):
    return {"rule": rule, "severity": severity, "device": device, "message": message}


def audit(devices):
    findings = []
    for i, d in enumerate(devices):
        if not isinstance(d, dict):
            # can't audit what we can't read — fail closed with an error, not a silent skip
            findings.append(_f("invalid-entry", "error", f"#{i}", "inventory entry is not an object"))
            continue
        did = d.get("id") if d.get("id") not in (None, "") else f"#{i}"  # distinct, even without ids
        model = d.get("model")
        if model is not None and not isinstance(model, str):
            findings.append(_f("invalid-field", "error", did,
                f"model must be a string (got {type(model).__name__}) — firmware cannot be checked"))
            model = None

        if model in EOL_MODELS:
            findings.append(_f("eol-device", "error", did,
                f"{model} is end-of-life — no security updates, replace it"))

        min_ver = MIN_SAFE_FIRMWARE.get(model)
        if min_ver is None and model not in EOL_MODELS:
            # Unknown is not "fine": with no advisory data the firmware simply cannot be verified.
            what = f'model "{model}" is not in' if model else "no model given, so the device can't be found in"
            findings.append(_f("unknown-model", "warn", did,
                f"{what} the advisory knowledge base — firmware cannot be verified"))
        if min_ver is not None:
            fw = _parse_version(d.get("firmware"))
            if fw is None:
                findings.append(_f("firmware-unknown", "warn", did,
                    f'firmware "{d.get("firmware")}" is unparseable — cannot verify'))
            elif fw < min_ver:
                findings.append(_f("firmware-outdated", "error", did,
                    f'firmware {d.get("firmware")} is below the minimum safe {".".join(map(str, min_ver))}'))

        creds = d.get("credentials")
        if creds is None:
            creds = {}
        elif not isinstance(creds, dict):   # [], 0, false, "admin:admin" — all unreadable, say so
            findings.append(_f("invalid-field", "error", did, "credentials must be an object"))
            creds = {}
        pw = creds.get("password")
        pw = "" if pw is None else str(pw)  # null / missing is blank, not the string "None"
        pair = (str(creds.get("username") or "").lower(), pw)
        if pair in DEFAULT_CREDS:
            findings.append(_f("default-credentials", "error", did,
                "device uses a well-known default username/password"))
        # blank only when a login is actually described — a block holding just
        # password_is_default=false is the safe way to omit a real password (see README)
        if ("username" in creds or "password" in creds) and pw.strip() == "":
            findings.append(_f("blank-password", "error", did,
                "device has credentials but an empty or missing password"))
        if creds.get("password_is_default"):
            findings.append(_f("default-password-flag", "error", did,
                "password is marked as default/unchanged"))

        services = d.get("services", [])
        if not isinstance(services, list):
            # a bare string would be checked letter by letter and pass — refuse instead
            findings.append(_f("invalid-field", "error", did,
                f"services must be a list (got {type(services).__name__}) — cannot check exposure"))
            services = []
        for svc in services:
            if str(svc).lower() in INSECURE_SERVICES:
                findings.append(_f("insecure-service", "warn", did,
                    f"{svc} management is unencrypted — exposes credentials/traffic"))

    return findings


def quarantine_list(findings):
    """Devices with at least one error — candidates to isolate in their own zone.

    Hand-off point to kitchen-microsegmenter: put these in a low-trust zone with no up-tier flows
    until they are patched or replaced.
    """
    return sorted({str(f["device"]) for f in findings if f["severity"] == "error"})


def has_errors(findings):
    return any(f["severity"] == "error" for f in findings)
