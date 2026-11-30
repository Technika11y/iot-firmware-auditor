# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0-alpha] — 2026-11-30

### Added
- `--sarif` output (SARIF 2.1.0): each finding's device id is its logical location and leads the
  alert message (GitHub doesn't display logical locations).
  Results carry a stable fingerprint so separate findings stay separate alerts; file paths are
  written repo-relative (never an absolute path).
- Rules: `blank-password` (error), `unknown-model` (warn — a model with no firmware floor and no EOL record cannot be called safe).
- Insecure services: `tftp`, `rlogin`, `snmpv1`, `snmpv2c`.
- CLI ends with “Recommend isolating until fixed: …” — the devices with error findings, ready to drop into a kitchen-microsegmenter `iot` zone.
- README warning: don't commit real device passwords to run this in CI.

### Fixed
- `blank-password` only fires when a login is described (a `username` or `password` key) — a block
  holding just `password_is_default: false` is the safe way to omit a real password.
- Devices without an id are labelled by position (`#0`, `#1`) instead of all collapsing to `?`.
- A `null` or whitespace password is now blank (it was read as the string `"None"`).
- `services` given as a string was checked letter by letter and passed; it is now an
  `invalid-field` error, as is a non-object `credentials`. A non-object inventory entry is an
  `invalid-entry` error instead of a crash.
- Quarantine list no longer crashes on mixed numeric/string device ids.
- A non-string `model` is an `invalid-field` error instead of a crash; `credentials` given as `[]`,
  `0` or `false` is an `invalid-field` error instead of being read as "no credentials"; a missing
  model no longer prints as `model "None"`.
- Malformed input exits 2 with a message instead of a traceback.

## [0.1.0-alpha]

### Added
- Initial pre-alpha release. The README status table is the authoritative list of what works,
  what is heuristic, and what is not built.
