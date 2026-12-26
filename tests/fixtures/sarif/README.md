# SARIF Test Fixtures

## Files

### `one_finding.sarif.json`

SARIF v2.1.0 fixture with a single finding used by unit tests.

- **Rule ID:** `generic-api-key`
- **Message:** `REDACTED` (matches `--redact` output from gitleaks)
- **File:** `config/settings.py`, line 42
- **Fingerprint:** `abc123def456` (synthetic, non-live)
- **Fingerprint field:** `partialFingerprints["commitSha/v1"]`

The synthetic credential value is never stored in this fixture — the message
field contains only `"REDACTED"`, mirroring real gitleaks output when `--redact`
is passed.

### `clean_scan.sarif.json`

SARIF v2.1.0 fixture with zero results — represents a clean scan output.

---

## Synthetic credentials

The unit test fixtures hold no credential value: `--redact` means only `REDACTED` appears in the
output. The end-to-end test builds a made-up `AKIA` string at run time, because gitleaks may skip
Amazon's published example key.

**SARIF schema version:** gitleaks v8.30.1 emits SARIF `v2.1.0`. The `$schema`
URL in these fixtures references the SARIF 2.1.0 RTM.5 JSON Schema.

**Fingerprint format:** The `.gitleaksignore` key format is
`commit:file:ruleId:startLine` (confirmed from gitleaks source: `detect/detect.go`
`AddFinding` function). The SARIF `partialFingerprints["commitSha/v1"]` field
contains ONLY the commit SHA — not the composite key. The baseline manager
therefore uses the gitleaks **JSON** report format (not SARIF), which includes
the full `Fingerprint` field with the correct composite value.
