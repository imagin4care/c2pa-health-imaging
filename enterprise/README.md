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

### 2. Durable credentials — keyed Fourier-Mellin watermark + C2PA (`c2pa_health_enterprise.watermark`)

Detached manifests can be stripped by non-compliant viewers or PACS re-saves. The
durable credential service embeds an invisible **keyed Fourier-Mellin watermark**
into the pixel data *before* signing, and archives the manifest in a provenance
repository keyed by the watermark ID. If the sidecar is lost, verification
transparently recovers it:

```python
from c2pa_health_enterprise.watermark import DurableCredentialService, LocalProvenanceRepository

service = DurableCredentialService(
    LocalProvenanceRepository("/var/provenance"),
    project_secret=os.environ["PROJECT_SECRET"],
    project_id="hospital-a",
)
protected = service.protect_dicom("scan.dcm", key, cert, cert_chain=chain)
# ... sidecar stripped in transit ...
result = service.verify_with_recovery(protected.file_path, trust_settings=trust)
```

**How it works.** The mark lives in the Fourier magnitude on a log-polar (Mellin)
lattice — the domain where rotation and scale become translations rather than
destruction. Each payload bit is the contrast between two adjacent cells, which
cancels local spectrum structure; cells are laid out from an HMAC of the project
secret, and the provenance id is carried in an HMAC-signed frame spread across the
volume's slices, so every chunk is recovered by combining evidence from many slices.
Embedding verifies each slice against its own read-back and raises the contrast only
where the anatomy masks the mark, so quiet slices stay barely touched. Extraction
searches whole-cell angular offsets, which is what makes an in-plane rotation
recoverable rather than fatal.

**Security properties.** Extraction requires the project secret — without it the
mark cannot be located, read, or forged. A wrong secret, a scrubbed mark, or a
forged pattern all fail closed (no id returned) rather than resolving to another
record. Keep `project_secret` in the enterprise service; never ship it with images.

**Measured behaviour** on a real 288×512×512 uint16 MR volume (PSNR 32.2 dB;
watermark + signature over 151 MB takes ~38 s, extraction ~6 s):

| Condition | Provenance id recovered |
|-----------|------------------------|
| Sidecar stripped, manifest recovered, signature re-verified | ✅ (`valid`) |
| DICOM → NIfTI conversion | ✅ |
| LSB scrub attack (randomize every low bit) | ✅ |
| Leading slices cropped | ✅ |
| Additive Gaussian noise, σ up to 10 | ✅ |
| 90° in-plane rotation | ✅ |
| Unwatermarked control | — (correctly none) |
| Read attempt without the project secret | — (correctly none) |

**Removal with the shared key.** Holding the project secret is enough to strip the
mark and hand out a clean study, or to re-mark a volume without stacking marks:

```python
removed_id = service.unprotect_dicom("scan.dcm")   # None if not marked under this key
```

Removal divides each cell's magnitude by the factor embedding multiplied it with,
after the mark authenticates — so it is refused on unmarked volumes and on volumes
marked under a different secret, and cannot be used to blindly scrub someone else's
provenance. On the 288×512×512 MR volume the mark is undetectable afterwards and
pixels return to within a mean of 1.6 levels of the original (45% bit-identical).
It is not bit-exact: rounding to integer pixels at embed and at removal is not
invertible, and the per-slice strength is inferred rather than stored.

**Watermark strength.** `alpha` is the cell contrast depth. The default escalates
per slice up to what that slice needs. A fixed low `alpha` (`verify=False`) is much
less visible but was **not** recoverable on real MR data in testing — at fixed
strength, extraction failed at every value up to 0.2, because anatomy correlates
across slices so host structure does not average out of the accumulated evidence.
Sub-0.01 marks are therefore only viable for *detecting* a mark, not for recovering
an authenticated payload; see the note in `fmt/embed.py`.

**Capacity requirement.** The payload needs enough spectrum to sit in: slices must
be about **256×256 or larger** with genuine broadband content, and the volume needs
at least three slices per chunk. `WatermarkCapacityError` is raised otherwise rather
than embedding something unreadable. Small-matrix volumes (e.g. 52×67) are below the
floor, and upsampling them does not help — interpolation adds no spectral content.
Requires uncompressed transfer syntaxes. `CloudProvenanceRepository` targets the
hosted repository.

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
