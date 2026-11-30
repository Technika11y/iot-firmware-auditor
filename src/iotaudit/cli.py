"""iot-firmware-auditor <devices.json> — audit a kitchen-IoT inventory.

Exit 1 if any error-severity finding (EOL, outdated firmware, default creds)."""
import argparse
import json
import sys

from .audit import audit, has_errors, quarantine_list

_ORDER = {"error": 0, "warn": 1, "info": 2}


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    parser = argparse.ArgumentParser(prog="iot-firmware-auditor")
    parser.add_argument("devices", help="device inventory JSON (list of devices)")
    parser.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0 for code scanning")
    args = parser.parse_args(argv)

    try:
        with open(args.devices) as fh:
            devices = json.load(fh)
        if not isinstance(devices, list):
            raise ValueError("inventory must be a JSON list of devices")
    except (OSError, ValueError) as e:  # JSONDecodeError is a ValueError
        print(f"iot-firmware-auditor: cannot read {args.devices}: {e}", file=sys.stderr)
        return 2

    findings = audit(devices)
    if args.sarif:
        from .sarif import to_sarif
        print(json.dumps(to_sarif(findings, args.devices), indent=2))
        return 1 if has_errors(findings) else 0
    for f in sorted(findings, key=lambda x: _ORDER.get(x["severity"], 9)):
        print(f"{f['severity'].upper():5} {f['rule']:22} {f['device']}: {f['message']}", file=sys.stderr)
    if not findings:
        print("OK — no firmware/credential issues found", file=sys.stderr)
    q = quarantine_list(findings)
    if q:
        print(f"\nRecommend isolating until fixed: {', '.join(q)}", file=sys.stderr)
        print("  (kitchen-microsegmenter: place these in an 'iot' zone with no up-tier flows)", file=sys.stderr)

    return 1 if has_errors(findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
