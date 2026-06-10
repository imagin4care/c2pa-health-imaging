# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-06-10

### Added
- Custom health imaging provenance manifests for DICOM and NIfTI.
- ECDSA P-256 signing with X.509 certificates and binding profiles.
- CLI (`c2pa-health`) for key generation, sign, verify, and inspect.
- FastAPI web validator with trusted-key enforcement and verification history.
- Trust policy with certificate validity checks and trusted fingerprint enforcement.
- Encrypted private key PEM support via `--password` / `--key-password`.
- Process-chain PHI guardrails for blocked parameter keys.
- GitHub Actions CI for tests, lint, and type checks.

### Security
- Web API key authentication for admin endpoints.
- Upload size limits and anonymized verification history references.
- CORS restricted to configured origins; OpenAPI docs disabled by default in compose.

### Notes
- Manifest timestamps are self-asserted (`timestamp_kind: self_asserted`), not RFC 3161 TSA timestamps.
- This is a custom provenance format, not interoperable C2PA JUMBF/COSE.
