# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- RFC 3161 trusted timestamps. `sign --tsa-url URL` obtains a Time-Stamp
  Authority token over the signature and stores it alongside the manifest
  (DICOM private element / NIfTI sidecar `timestamp_token`). When a TSA is used
  the manifest's `timestamp_kind` becomes `rfc3161` and the authoritative,
  independently verifiable time comes from the TSA token instead of the
  self-asserted clock.
- `verify` checks the timestamp token (message-imprint match, TSA CMS signature,
  certificate validity) and surfaces `timestamp`, `timestamp_authority`, and
  `timestamp_verified`. A signed `rfc3161` claim whose token is missing or
  invalid now verifies as `invalid`, binding the externally-stored token to the
  claim. `--tsa-cert` / `--tsa-bundle` optionally pin the trusted authority.
- `crypto.timestamp.issue_timestamp_token`: an in-process RFC 3161 issuer for
  air-gapped/enterprise authorities and offline testing.

### Changed
- `timestamp_kind` is now a signed manifest field (default `self_asserted`,
  unchanged for existing manifests).
- New dependency: `asn1crypto` (RFC 3161 / CMS structures).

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
- Manifest timestamps are self-asserted (`timestamp_kind: self_asserted`) unless
  a TSA is configured (see Unreleased).
- This is a custom provenance format, not interoperable C2PA JUMBF/COSE.
