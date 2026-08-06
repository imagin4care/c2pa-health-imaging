<p align="center">
  <img src="assets/logo/logo_blue-cross_yellow-chain_transparent.png" alt="Health Imaging Provenance Extension logo" width="200">
</p>

# Health Imaging Provenance Extension

Custom cryptographic provenance for **DICOM** and **NIfTI** health imaging formats using **detached C2PA / JUMBF manifests** (`.c2pa` sidecars).

This repository is the **open core**: format injection/extraction, local signing and hashing, an offline verification CLI, standard assertions (including AI-transparency marking), and self-signed certificate generation. A commercial **Enterprise Compliance Engine** (managed PKI, durable fingerprint credentials, automated MDR/AI Act reporting, high-throughput APIs) builds on top of it — see [docs/EDITIONS.md](docs/EDITIONS.md) and [enterprise/](enterprise/).

> **Conformance:** Manifests are produced by the official [`c2pa-python`](https://github.com/contentauth/c2pa-python) SDK (JUMBF / CBOR / COSE_Sign1). DICOM and NIfTI are not native C2PA media types, so manifests are **detached** and the asset file is not modified. A custom `com.imagin4care.health-binding` assertion carries the decoded-pixel `binding_hash` used for medical-grade content binding. Use `--tsa-url` for RFC 3161 timestamps when signing.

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
c2pa-health sign scan.dcm --key signer.key --cert signer-chain.pem \
  --binding-profile ct.json \
  --binding-keyword FrameOfReferenceUID
```

Signing writes a detached manifest at `scan.dcm.c2pa` (override with `--out`). The DICOM file itself is unchanged.

Artifacts signed before binding profiles were introduced verify using the legacy default keyword set when `binding_keywords` is absent from the manifest.

## Signing and verification

| Format | Manifest storage | Asset file |
|--------|------------------|------------|
| DICOM | Detached `<file>.c2pa` JUMBF manifest store | Unchanged |
| NIfTI | Detached `<file>.c2pa` JUMBF manifest store | Unchanged |

Signing uses the **C2PA SDK** (`c2pa-python`) with **ES256** / **COSE_Sign1** packaging. The manifest includes:

- Standard `c2pa.actions` (from `--process` / process chain)
- SDK hard binding (`c2pa.hash.data`) over the asset bytes via a detached sidecar (temporary `c2pa_anyfile` shim until upstream Python allows unknown MIME types with `set_no_embed`)
- Custom `com.imagin4care.health-binding` assertion with decoded-pixel `binding_hash`

Verification enforces:

- C2PA claim signature and trust anchors (`--trust-cert` / `--trust-bundle`)
- Custom health binding hash over decoded pixels / metadata

## CLI

```bash
# Generate a key pair (leaf + intermediate + root chain in --out-cert)
c2pa-health keygen --out-key signer.key --out-cert signer-chain.pem --password 'secret'

# Sign a DICOM or NIfTI file (writes <file>.c2pa)
c2pa-health sign scan.dcm --key signer.key --cert signer-chain.pem \
  --process "name=acquire;software=CT Scanner" \
  --process "name=denoise;software=Pipeline" \
  --tsa-url http://timestamp.digicert.com

# Verify with trusted CA / chain anchor
c2pa-health verify scan.dcm --trust-cert root-ca.pem --manifest scan.dcm.c2pa --json

# Inspect health-binding assertion from detached manifest
c2pa-health inspect volume.nii --manifest volume.nii.c2pa
```

Exit codes: `0` valid, `1` invalid, `2` cannot verify, `3` untrusted signer.

Process-chain parameters block PHI-like keys (`patient_id`, `accession_number`, etc.).

Signing is fully offline unless `--tsa-url` is given; timestamps are otherwise self-asserted.

## AI transparency (EU AI Act Art. 50)

Each process action can carry an IPTC `digitalSourceType` marking whether the image was
generated or modified by AI. Short names expand to the full IPTC URI and are emitted both in
the standard `c2pa.actions` assertion (readable by any C2PA validator) and in the
health-binding assertion:

```bash
# Fully AI-generated (e.g. pseudo-CT synthesized from MRI)
c2pa-health sign pseudo_ct.dcm --key signer.key --cert signer-chain.pem \
  --process "name=created;software=MRI-to-CT model v2;source_type=trainedAlgorithmicMedia"

# AI-modified (e.g. generative artifact inpainting)
c2pa-health sign scan.dcm --key signer.key --cert signer-chain.pem \
  --process "name=edited;software=MAR model;source_type=compositeWithTrainedAlgorithmicMedia"
```

Recognized short names include `trainedAlgorithmicMedia`, `compositeWithTrainedAlgorithmicMedia`,
`algorithmicallyEnhanced`, `digitalCapture`, and other IPTC digital source types; full URIs are
accepted as-is. See [docs/ART50_SCENARIOS.md](docs/ART50_SCENARIOS.md) for scenario guidance.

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
