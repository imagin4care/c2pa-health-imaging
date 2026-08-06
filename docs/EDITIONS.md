# Editions: Open Core vs. Enterprise Compliance Engine

`c2pa-health-imaging` follows an **open-core** model. The free package is designed for
frictionless adoption by academic researchers, small developers, and hospitals experimenting
with cryptographic provenance — pure C2PA standards, no vendor lock-in. The paid tier targets
SaMD builders, hospital networks, and clinical trials that must prove regulatory compliance
under MDR/IVDR and the EU AI Act.

## Free package — the open core (`c2pa-health-imaging`, MIT)

| Capability | Where |
|------------|-------|
| Format injection & extraction (DICOM/NIfTI) — read medical imaging files and attach detached C2PA manifests (`.c2pa` sidecars) | `dicom/`, `nifti/`, `c2pa_manifest/`, `c2pa_anyfile/` (temp MIME shim) |
| **Local signing & hashing** — decoded-pixel binding hash + ES256/COSE_Sign1 signature with a locally provided private key ("hard binding" between metadata and pixels) | `binding.py`, `crypto/`, `provenance.py` |
| **Offline verification CLI** — check signatures and read manifests locally, no server required; timestamping (RFC 3161) is strictly opt-in via `--tsa-url` | `cli.py` (`c2pa-health verify / inspect`) |
| **Basic assertion support** — software name, creation timestamp, process chain, and AI-transparency marking (`digitalSourceType`, IPTC vocabulary) | `process_chain.py`, `c2pa_manifest/definition.py` |
| **Self-signed certificates** — generate and manage local root/intermediate/leaf chains (`c2pa-health keygen`); mathematically secure, institutionally untrusted by design | `crypto/keys.py` |

## Paid service — Enterprise Compliance Engine (`c2pa-health-imaging-enterprise`, commercial)

Lives in [`enterprise/`](../enterprise/) as a separate, commercially licensed package that
depends on the open core.

| Feature | Problem it solves | Module |
|---------|-------------------|--------|
| **Managed PKI** | Managing root CAs and issuing certificates across hundreds of hospital edge devices is a massive security risk. The managed CA provisions, rotates, and revokes device credentials so every signature chains to a central, verifiable authority. | `enterprise/pki/` |
| **Durable credentials (fingerprint + C2PA)** | Sidecar manifests can be stripped by non-compliant DICOM viewers or PACS re-saves. A keyed transform-invariant fingerprint of the unmodified pixel data lets the service look up the original provenance record in a secure repository — no pixels are modified. | `enterprise/fingerprint/` |
| **Automated regulatory reporting** | The EU AI Act requires post-market surveillance and data-governance documentation for high-risk systems. The engine ingests C2PA telemetry and formats audit-ready reports for Notified Body reviews (model usage, AI-marked content, verification failures, clinician intervention rates). | `enterprise/reporting/` |
| **High-throughput cloud APIs** | Local CLI tooling is too slow for millions of scans. Load-balanced REST APIs batch-sign and batch-verify large cohorts while maintaining cryptographic custody. | `enterprise/api/` |

## Upgrade path

The enterprise package never forks the cryptography: signing, binding, and verification are
the same audited open-core code paths. Enterprise adds identity (managed PKI), durability
(fingerprints), scale (APIs), and compliance evidence (reporting) around them.
