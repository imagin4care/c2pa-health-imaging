<p align="center">
  <img src="assets/logo/logo_blue-cross_yellow-chain_transparent.png" alt="Health Imaging Provenance Extension logo" width="200">
</p>

# Health Imaging Provenance Extension

Custom cryptographic provenance for **DICOM** and **NIfTI** health imaging formats.

> **Important:** This project implements a **custom provenance manifest** (JSON sidecar / DICOM private block). It is **not** interoperable C2PA (no JUMBF/COSE). Manifest timestamps are **self-asserted** by default (`timestamp_kind: self_asserted`); pass `--tsa-url` to attach an independently verifiable **RFC 3161** Time-Stamp Authority timestamp (`timestamp_kind: rfc3161`). See [Trusted timestamps](#trusted-timestamps-rfc-3161).

## Install

```bash
# From PyPI (after publish)
pip install c2pa-health-imaging

# From source (editable, for development)
pip install -e ".[dev]"
```

The CLI command is **`c2pa-health`** (short for health-imaging provenance). Requires Python 3.10+.

```bash
c2pa-health --help
```

## Binding model

A single **binding profile** produces a deterministic SHA-256 hash over:

- decoded pixel / voxel values (little-endian, C-contiguous — not raw compressed bytes)
- canonical metadata that defines interpretation and geometry (rescale, spacing, affine, etc.)

### DICOM binding profile

DICOM binding always includes **mandatory** keywords required by the Image Pixel Module (e.g. `Rows`, `Columns`, `BitsAllocated`, `PhotometricInterpretation`). Additional keywords can be supplied at sign time; the resolved list is stored in the signed manifest so verification does not depend on local config.

```json
{
  "additional_keywords": ["RescaleSlope", "RescaleIntercept", "PixelSpacing"]
}
```

```bash
c2pa-health sign scan.dcm --key signer.key --cert signer.pem \
  --out signed.dcm \
  --binding-profile ct.json \
  --binding-keyword FrameOfReferenceUID
```

Artifacts signed before binding profiles were introduced verify using the legacy default keyword set when `binding_keywords` is absent from the manifest.

## Signing and verification

| Format | Storage |
|--------|---------|
| DICOM | Private manifest block plus a `DigitalSignaturesSequence` item (custom binding reference, not full PS3.15 MAC) |
| NIfTI | Detached sidecar `<file>.c2pa.json` |

Signing uses **ECDSA P-256** with an **X.509** certificate embedded in the signed artifact.

Verification enforces:

- ECDSA signature over the manifest claim
- Certificate validity window (not before / not after)
- Trusted signer policy (CLI: `--trust-cert` / `--trust-bundle`; web: trusted keys in DB)

## CLI

```bash
# Generate a key pair (optional encryption)
c2pa-health keygen --out-key signer.key --out-cert signer.pem --password 'secret'

# Sign a DICOM or NIfTI file
c2pa-health sign scan.dcm --key signer.key --cert signer.pem --out signed.dcm \
  --process "name=acquire;software=CT Scanner" \
  --process "name=denoise;software=Pipeline"

# Verify with trusted signer certificate
c2pa-health verify signed.dcm --trust-cert signer.pem --json

# Inspect manifest / process chain
c2pa-health inspect volume.nii
```

Exit codes: `0` valid, `1` invalid, `2` cannot verify, `3` untrusted signer.

Process-chain parameters block PHI-like keys (`patient_id`, `accession_number`, etc.).

## Trusted timestamps (RFC 3161)

By default the manifest timestamp is the signer's local clock — signed, but not
independently verifiable. To prove *when* a file was signed against a trusted
third party, request an **RFC 3161** timestamp from a Time-Stamp Authority (TSA).

The token is computed over the **signature** (so it proves the signature, and
therefore the signed claim, existed at or before the TSA's time) and is stored
next to the manifest — a DICOM private element for DICOM, the `timestamp_token`
field of the sidecar for NIfTI.

```bash
# Sign and attach a trusted timestamp
c2pa-health sign scan.dcm --key signer.key --cert signer.pem --out signed.dcm \
  --tsa-url http://timestamp.example.org/tsr

# Verify, pinning the trusted timestamp authority certificate (optional)
c2pa-health verify signed.dcm --trust-cert signer.pem --tsa-cert tsa.pem
# status: valid
# timestamp: 2026-06-16T19:52:35+00:00 (RFC 3161 TSA, verified)
# timestamp_authority: CN=Example TSA,O=Example
```

Verification of an `rfc3161` manifest checks that:

- the token's message imprint matches the signature,
- the TSA's CMS signature over the token is valid,
- the TSA certificate is within its validity window, and
- (when `--tsa-cert` / `--tsa-bundle` is given) the TSA is one of the pinned authorities.

Because `timestamp_kind` is part of the **signed** claim, a manifest that claims
an `rfc3161` timestamp but whose token is missing or invalid verifies as
**invalid** — the token cannot be silently stripped.

> **What you still need:** a reachable TSA endpoint at sign time (signing becomes
> online), and — for end-to-end trust — validation of the TSA's certificate chain
> to a trusted root with the `id-kp-timeStamping` extended key usage. This release
> verifies the TSA signature and validity window and supports pinning specific TSA
> certificates; it does not yet build a full chain to a configured root store or
> check TSA revocation. For air-gapped deployments, `crypto.timestamp.issue_timestamp_token`
> provides an in-process issuer.

## Web validator

FastAPI + SQLite validator with **trusted-key enforcement** and API-key auth for admin routes.

```bash
# From repository root (web package is monorepo-local, not pip-installed)
pip install -e ".[web]"
export API_KEY=dev-secret
export REQUIRE_AUTH=true
uvicorn web.backend.app:app --reload --port 8000
```

Or with Docker:

```bash
export API_KEY=change-me-in-production
docker compose up --build
```

- Frontend: http://localhost:8080 (proxies `/api` to backend)
- Health: http://localhost:8080/api/../health via backend internal port

Configure via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `API_KEY` | (empty) | Required when `REQUIRE_AUTH=true` |
| `REQUIRE_AUTH` | `true` | Protect history/trusted-key admin routes |
| `CORS_ORIGINS` | `http://localhost:8080` | Comma-separated allowed origins |
| `MAX_UPLOAD_BYTES` | `536870912` | Max upload size (512 MiB) |
| `DOCS_ENABLED` | `false` | Expose OpenAPI `/docs` |

Uploaded filenames are **not** stored; history uses anonymized `upload_ref` values.

## Tests

```bash
pytest
make lint
make docker-test
```

## Project layout

```
src/c2pa_health_imaging/   Python library (binding, crypto, DICOM, NIfTI, CLI)
web/backend/               FastAPI + SQLite API (monorepo-local)
web/frontend/              React + Vite + Catalyst UI Kit
tests/                     pytest suite
```

## License

MIT — see [LICENSE](LICENSE) and [CHANGELOG](CHANGELOG.md).
