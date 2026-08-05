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

### 2. Durable credentials — watermark + C2PA (`c2pa_health_enterprise.watermark`)

Detached manifests can be stripped by non-compliant viewers or PACS re-saves. The
durable credential service embeds an invisible watermark (≤1 gray level, LSB plane)
into the pixel data *before* signing, and archives the manifest in a provenance
repository keyed by the watermark ID. If the sidecar is lost, verification
transparently recovers it:

```python
from c2pa_health_enterprise.watermark import DurableCredentialService, LocalProvenanceRepository

service = DurableCredentialService(LocalProvenanceRepository("/var/provenance"))
protected = service.protect_dicom("scan.dcm", key, cert, cert_chain=chain)
# ... sidecar stripped in transit ...
result = service.verify_with_recovery(protected.file_path, trust_settings=trust)
```

Requires uncompressed transfer syntaxes; the watermark survives any routing that
preserves exact pixel values. `CloudProvenanceRepository` targets the hosted repository.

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
