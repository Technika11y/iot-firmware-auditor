# Kitchen IoT Firmware Auditor

> Audits a commercial-kitchen IoT inventory for **outdated/EOL firmware, default credentials, and
> unencrypted management services** — the weak devices that a flat network lets pivot to the POS.
>
> Part of the **Technika11y** suite · *Root access for everyone.* · pairs with `kitchen-microsegmenter`

[![ci](https://github.com/technika11y/iot-firmware-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/technika11y/iot-firmware-auditor/actions/workflows/ci.yml)
![status](https://img.shields.io/badge/status-pre--alpha-orange)
![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![python](https://img.shields.io/badge/python-3.10%2B-informational)

---

## Quick start

```bash
git clone https://github.com/technika11y/iot-firmware-auditor && cd iot-firmware-auditor
PYTHONPATH=src python3 -m iotaudit.cli examples/devices.json
```

## Status — read this first

**Pre-alpha (`v0.2.0a0`). Honest state of the code:**

| Capability | State |
|---|---|
| Flag outdated firmware (below a per-model minimum) | ✅ works, tested |
| Flag end-of-life models | ✅ works, tested |
| Flag well-known default credentials + a "password unchanged" flag | ✅ works, tested |
| Flag unencrypted management services (telnet/ftp/http) | ✅ works, tested |
| Flag more unencrypted / legacy services: tftp, rlogin, SNMP v1/v2c | ✅ works, tested |
| Flag a **blank password** (error) and a model missing from the knowledge base (`unknown-model` warn — unknown is not "safe") | ✅ works, tested |
| Quarantine hand-off: lists devices to isolate, for a `kitchen-microsegmenter` `iot` zone | ✅ works, tested |
| **SARIF 2.1.0 output** (`--sarif`) for GitHub code scanning | ✅ works, tested |
| Exit 1 on any error-severity finding (CI gate) | ✅ works |
| Live device probing / discovery | ❌ out of scope — you supply the inventory |
| Advisory-feed-backed knowledge base (CVEs, real firmware floors) | ⚠️ starter data only — [roadmap](#roadmap) |

The knowledge base (safe-firmware floors, EOL models, default creds) is a **small starter set**.
Feed it from a maintained advisory source before relying on it.

## Why it exists

`kitchen-microsegmenter` contains the blast radius; this finds the devices most likely to *be* the
breach — the temp probe on ancient firmware with `admin/admin` still set. Point it at your device
inventory and it tells you which ones to patch, replace, or lock down first.

## Usage

```bash
PYTHONPATH=src python -m iotaudit.cli examples/devices.json
```

```
ERROR firmware-outdated      kds-1: firmware 3.0.5 is below the minimum safe 3.1.0
ERROR default-credentials    kds-1: device uses a well-known default username/password
WARN  insecure-service       kds-1: telnet management is unencrypted — exposes credentials/traffic
WARN  insecure-service       kds-1: http management is unencrypted — exposes credentials/traffic

Recommend isolating until fixed: kds-1
  (kitchen-microsegmenter: place these in an 'iot' zone with no up-tier flows)
```

Add `--sarif` to get SARIF 2.1.0 for GitHub code scanning instead.

> **Don't commit real device passwords.** The `credentials` block exists so the auditor can spot
> factory defaults and blanks. If you run it in CI, keep the inventory out of the repository (a CI
> secret or an artifact from your asset system), or replace a device's whole login (username and
> password) with `"credentials": {"password_is_default": false}` and keep only known defaults in the
> file. Keeping the username but dropping the password reads as a blank password — an error.

## Roadmap

- [ ] Advisory-feed-backed knowledge base (CVE / vendor floors)
- [ ] Credential entropy scoring (not just exact default matches)
- [ ] Emit a device-risk weighting for `kitchen-microsegmenter` to consume
- [x] SARIF output
- [ ] The shared Technika11y CI gate

## License

[Apache-2.0](LICENSE). See [`SECURITY.md`](SECURITY.md).

---

**Part of the [Technika11y](https://github.com/technika11y) suite** · [technika11y.github.io](https://technika11y.github.io/) · security, compliance, and accessibility as one discipline.
