# c2pa-health-imaging Enterprise Compliance Engine

Commercial extension of the open-core [`c2pa-health-imaging`](../README.md) package for
SaMD builders, hospital networks, and clinical trials that must prove regulatory
compliance under MDR/IVDR and the EU AI Act. See [docs/EDITIONS.md](../docs/EDITIONS.md)
for the full open-core vs. enterprise feature split.

> **License:** proprietary — requires a commercial subscription (see [LICENSE](LICENSE)).
> The open core remains MIT and is never forked: enterprise features wrap the same
> audited signing, binding, and verification code paths.

## Features

### 1. Managed PKI (`c2pa_health_enterprise.pki`)

A managed certificate authority that provisions, rotates, and revokes signing
credentials for fleets of edge devices. Every signature chains to one organizational
trust anchor, so verifiers configure a single root instead of per-device allowlists.

```python
from c2pa_health_enterprise.pki import ManagedCertificateAuthority

ca = ManagedCertificateAuthority(organization="General Hospital")
credential = ca.issue_device_credential("ct-scanner-01")
# credential.private_key / credential.certificate_chain plug directly into
# c2pa_health_imaging sign_file(); verifiers trust ca.trust_anchor_pem().
replacement = ca.rotate_device_credential(credential)   # revokes the old serial
crl = ca.crl_pem()                                      # signed CRL for distribution
```

`PKIServiceClient` provides the same operations against the hosted CA service via CSR
enrollment — private keys are generated on-device and never leave it.

### 2. Durable credentials — keyed robust fingerprint + C2PA (`c2pa_health_enterprise.fingerprint`)

Detached manifests can be stripped by non-compliant viewers or PACS re-saves. The
durable credential service computes a **transform-invariant fingerprint** of the
unmodified pixel data, keys it with the project secret, and archives the manifest
in a provenance repository under that key. Pixels are never touched. If the
sidecar is lost, verification transparently recovers it:

```python
from c2pa_health_enterprise.fingerprint import DurableCredentialService, LocalProvenanceRepository

service = DurableCredentialService(
    LocalProvenanceRepository("/var/provenance"),
    project_secret=os.environ["PROJECT_SECRET"],
    project_id="hospital-a",
)
protected = service.protect_dicom("scan.dcm", key, cert, cert_chain=chain)
# ... sidecar stripped in transit ...
result = service.verify_with_recovery(protected.file_path, trust_settings=trust)
```

**How it works.** The fingerprint is a 64-bit code from the image's log-polar
Fourier spectrum: the FFT magnitude discards translation, log-polar resampling
turns rotation and uniform scale into axis shifts, and a second FFT magnitude
discards those shifts. Coarse spectrum coefficients thresholded against their
median give the code plus a per-bit confidence. The repository key is
`HMAC-SHA256(project_secret, project_id || code)`. At lookup time the query
enumerates flip-subsets of its 12 least-confident bits best-first and probes the
repository per candidate, so mild distortions (which only flip weak bits) still
resolve, while shear or anisotropic scaling flips strong bits and exhausts
without a hit.

**Security properties.** Without the project secret a lookup key can be neither
computed from an image nor forged: a wrong secret, a foreign project id, or an
affine-distorted image all fail closed (no id returned) rather than resolving to
another record. Keep `project_secret` in the enterprise service; never ship it
with images. The secret must be a high-entropy random value (32+ bytes from a
CSPRNG), not a human-chosen passphrase: provenance ids are exposed in URLs and
logs, and a guessable secret lets anyone who also holds an image brute-force it
offline and forge keys for the whole project.

**Retrieval behaviour** (synthetic 40×256×256 phantom, see
`tests/test_fingerprint.py`):

| Query image | Provenance id recovered |
|-------------|------------------------|
| Unmodified | ✅ |
| Sidecar stripped, manifest recovered, signature re-verified | ✅ (`valid`) |
| Bilinear resampling (×0.70 and ×1.25) | ✅ |
| In-plane rotation 12° + translation 10 px | ✅ |
| Border crop ~15 % per side | ✅ |
| Shear 0.25 | — (correctly none) |
| Anisotropic scale 1.0×1.3 | — (correctly none) |
| Lookup without the project secret | — (correctly none) |

**Known limitation.** Near-duplicate images with little structural content
(e.g. two smooth phantoms differing only in a low-frequency parameter) can
land within the 12-weak-bit enumeration budget of each other's codes and
cross-retrieve; discriminative separation is only guaranteed for structurally
distinct content, and a separation test across a corpus of similar clinical
images is future work.

Because nothing is embedded, there is nothing to remove: releasing a clean study
is just not registering it, and re-protecting a volume never stacks marks.
`CloudProvenanceRepository` targets the hosted repository; note that lookup
issues up to 4096 key probes, which is free against the local repository but
argues for a batch-probe endpoint before using enumeration against the hosted
service. Probe traffic also reveals whether a given image is registered (a hit
stops early, a miss exhausts the cap) — treat repository access itself as
sensitive.

### 3. Automated regulatory reporting (`c2pa_health_enterprise.reporting`)

Ingests C2PA telemetry from deployed endpoints and formats audit-ready reports for
Notified Body reviews: record-keeping coverage (AI Act Art. 12), synthetic-content
transparency (Art. 50), integrity/trust failures (MDR Annex III), clinician
intervention rates (Art. 14), and per-model / per-device usage.

```python
from c2pa_health_enterprise.reporting import TelemetryLog, build_surveillance_report, render_markdown

report = build_surveillance_report(log.events, organization="General Hospital", period="2026-08")
Path("pms-2026-08.md").write_text(render_markdown(report))
```

### 4. High-throughput APIs (`c2pa_health_enterprise.api`)

Stateless FastAPI service for batch signing and verification behind a load balancer.
Signing keys stay in the service (managed custody); clients upload assets, never keys.

```python
from c2pa_health_enterprise.api import create_app
from c2pa_health_enterprise.api.app import ServiceConfig

app = create_app(ServiceConfig(api_key=..., private_key=..., certificate=..., trust_anchor_paths=[...]))
# uvicorn module:app --workers 8
```

Endpoints: `GET /health`, `POST /v1/sign`, `POST /v1/verify`, `POST /v1/batch/verify`
(all `X-API-Key` protected except `/health`).

## Development

```bash
pip install -e ".[dev]"      # from enterprise/, with the open core installed
pytest                       # runs enterprise/tests
```
