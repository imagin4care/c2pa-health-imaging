# C2PA & EU AI Act Compliance Roadmap

> Scope: assessment of the **Health Imaging Provenance Extension** against (1) the
> [C2PA technical specification](https://c2pa.org/specifications/specifications/2.1/specs/C2PA_Specification.html)
> and (2) the data-provenance / governance / transparency duties of the
> **EU AI Act (Regulation (EU) 2024/1689)** as summarized in [`docs/AI_ACT.md`](./AI_ACT.md).
>
> This repository emits **detached C2PA manifest stores** (`.c2pa`) via the official `c2pa-python` SDK,
> plus a custom health-binding assertion for decoded-pixel integrity. The goal of this document is to
> track remaining gaps toward full C2PA ecosystem interoperability and AI Act readiness.

---

## 1. Executive summary

| Dimension | Status |
|-----------|--------|
| Cryptographic integrity binding of imaging content | Solid foundation |
| Signer authentication (X.509 + ECDSA P-256) | Solid foundation |
| C2PA wire-format interoperability (JUMBF/CBOR/COSE) | **Implemented** (detached `.c2pa` via `c2pa-python`) |
| Trusted timestamping (RFC 3161) | **Optional** (`--tsa-url` at sign time) |
| Certificate revocation / chain building | Partial (C2PA trust anchors via `--trust-cert` / `--trust-bundle`) |
| AI-generated / synthetic content marking (AI Act Art. 50) | **Partial** (per-action `digitalSourceType`, IPTC vocabulary; region-level marking pending) |
| Lifecycle logging / continuous traceability (AI Act Art. 12) | Partial / weak |
| Repo/code/doc consistency (web validator, versions) | **Broken** — see §5 |

The core cryptography and binding model are well built and honest about their limitations.
The biggest gaps are: **C2PA wire-format interoperability**, **trustworthy time**, **revocation**,
**explicit AI-generation marking**, and a **documentation-vs-code mismatch** (the README/CHANGELOG
describe a web validator and Docker compose stack that are not present in the repository).

---

## 2. What is OK

### 2.1 Cryptography & binding
- **Deterministic content binding.** `binding_hash()` hashes *decoded* pixel/voxel values (little-endian,
  C-contiguous) plus canonical metadata, with a versioned domain prefix (`binding:v1`). For medical imaging
  this is more meaningful than hashing compressed bytes, and is conceptually a C2PA *hard binding*.
- **Strong, standard primitives.** ES256 / COSE_Sign1 via `c2pa-python`; X.509 chains with C2PA-accepted `emailProtection` EKU (`crypto/keys.py`).
- **Detached JUMBF manifests.** Both DICOM and NIfTI produce standards-compliant `.c2pa` sidecars; asset bytes are not modified.
- **Custom health binding preserved.** `com.imagin4care.health-binding` assertion stores decoded-pixel `binding_hash` and process chain metadata.
- **Versioned manifest & profile.** `spec_version`, `binding_keywords`, and a `legacy_default` profile path give forward/backward compatibility for verification.

### 2.2 Trust & validation
- **C2PA trust anchors** mapped from CLI `--trust-cert` / `--trust-bundle` to SDK `Settings`.
- **Clear, distinct verification outcomes**: `valid / invalid / untrusted / cannot_verify` with matching
  CLI exit codes (`0/1/2/3`) — good for automation and audit.

### 2.3 Privacy & safety (relevant to AI Act governance)
- **PHI guardrails** in `process_validation.py`: blocks `patient_id`, `mrn`, `accession_number`, etc. from
  process-chain parameters, with size/count caps to limit abuse.
- **Honest documentation of limitations.** README explicitly states this is *not* interoperable C2PA and that
  timestamps are self-asserted — this transparency is itself good practice.

### 2.4 Provenance-of-processing (AI Act Art. 10 spirit)
- `ProcessChain` / `ProcessAction` records ordered processing steps (name, software, timestamp, parameters),
  which is the right shape for documenting how an image was produced/transformed.

---

## 3. What is NOT OK (gaps & non-conformance)

### 3.1 C2PA specification gaps
| Area | C2PA expectation | Current state |
|------|------------------|---------------|
| Container format | JUMBF boxes (ISO/IEC 19566-5) | Detached `.c2pa` manifest store |
| Manifest encoding | CBOR | CBOR (via SDK) |
| Signature | COSE_Sign1 | COSE_Sign1 (via SDK) |
| Assertions | Standard schemas (`c2pa.actions`, `c2pa.hash.data`, …) | `c2pa.actions` + custom `com.imagin4care.health-binding` |
| Ingredients | `c2pa.ingredient` linking parent manifests/edits | Asset referenced as ingredient; no multi-hop ingredient chains yet |
| Claim generator | `claim_generator` / `claim_generator_info` | Present (`c2pa-health-imaging`) |
| Timestamps | RFC 3161 TSA token inside COSE (`sigTst`) | Optional `--tsa-url`; informational self-asserted timestamp in health assertion |
| Trust | Chain building + revocation (OCSP/CRL) + trust lists | Trust anchors via CLI; no OCSP/CRL yet |
| **Net effect** | Interoperable with any C2PA validator | **Partial** — manifests are valid JUMBF; DICOM/NIfTI require detached workflow |

### 3.2 Trust / time weaknesses
- **No trusted timestamp.** `timestamp_kind: self_asserted` means a signer can backdate/forward-date freely;
  no proof the signature existed at a claimed time. Undermines legal traceability.
- **No revocation checking.** A compromised/revoked signer cert still validates if its fingerprint was trusted.
- **No certificate chain validation.** Only the leaf fingerprint is checked; no path to a CA / trust anchor,
  and self-signed certs are the default (`generate_keypair`).

### 3.3 AI Act gaps
- **Article 50 (synthetic-content marking): not addressed.** There is no way to declare that a step (e.g. an
  AI denoiser, super-resolution, or generative reconstruction) produced **artificially generated or
  manipulated** content, and no machine-readable "this is AI-generated" flag. C2PA's `digitalSourceType`
  (e.g. `trainedAlgorithmicMedia`) has no equivalent here.
- **Robustness (Recital 133): weak.** The NIfTI sidecar and DICOM private block are **trivially strippable**;
  the open core has no soft binding, so provenance does not survive sidecar stripping (the enterprise fingerprint service addresses this).
- **Article 12 (continuous traceability): partial.** Process chain is captured *at sign time* only. There is
  no append-only / tamper-evident lifecycle log, and timestamps are not trustworthy (see §3.2).
- **Article 10 (dataset-level governance): out of scope today.** The tool operates per-artifact; it has no
  notion of dataset provenance summaries, selection criteria, or bias-analysis metadata.
- **Article 53 (GPAI training transparency / opt-out): not represented.** No assertion for training/mining
  consent (C2PA `c2pa.training-mining`), which would let data owners signal opt-outs.

### 3.4 Repository / consistency defects
- **Missing web validator.** README, CHANGELOG, `pyproject` (`[web]` extra, `[tool.coverage.run] web.backend`)
  and the project layout all describe a **FastAPI + SQLite backend and React frontend under `web/`**, but the
  `web/` directory **does not exist** in the repo. All "Web validator" instructions are currently non-functional.
- **Missing Docker compose.** README references `docker compose up --build` and a frontend on `:8080`, but
  there is **no `docker-compose.yml`**, and the `Dockerfile` only runs `pytest` (it is a test image, not a
  service image).
- **Version mismatch.** `pyproject.toml` = `0.0.1`, `CHANGELOG.md` = `[0.1.0]`. README install block implies a
  publishable package.
- **Naming friction.** The project name/package (`c2pa-health-imaging`, CLI `c2pa-health`) implies C2PA
  conformance it does not have. This is disclaimed in the README but remains a discoverability/expectation risk.

---

## 4. What should be updated (prioritized backlog)

Priority key: **P0** = correctness/consistency now · **P1** = trust/compliance hardening · **P2** = C2PA interop · **P3** = advanced AI Act.

### P0 — Fix what is broken or misleading
1. Reconcile the **web validator**: either re-add the `web/` package or remove all references (README §"Web
   validator", CHANGELOG, `[web]` extra, `web.backend` coverage source, compose instructions).
2. Add a real `docker-compose.yml` (and a service `Dockerfile`/target) **or** delete the compose instructions.
3. Align **version numbers** across `pyproject.toml`, `CHANGELOG.md`, and `__init__.py`.
4. Add a short **"Conformance & Disclaimers"** section clarifying "C2PA-inspired, not C2PA-interoperable".

### P1 — Trust & traceability hardening
5. **RFC 3161 trusted timestamps**: integrate a TSA, embed the token, verify it; introduce
   `timestamp_kind: rfc3161`. Directly strengthens AI Act Art. 12.
6. **Certificate chain validation + revocation** (OCSP/CRL), trust-anchor/CA support instead of leaf-only
   fingerprints.
7. **Tamper-evident process/audit log**: append-only, hash-linked entries to approximate Art. 12 logging.

### P2 — C2PA interoperability
8. ~~Emit a **C2PA-compliant manifest**~~ **Done (detached `.c2pa`)** — extend with embedded manifests if/when formats are supported natively.
9. Model edits as **`c2pa.ingredient`** chains so multi-step pipelines form a verifiable provenance graph.
10. Validate manifests in independent tools (e.g. `c2patool`) and document trust-anchor setup for `keygen` chains.

### P3 — Advanced AI Act features
11. ~~**AI-generation marking (Art. 50)**~~ **Done (per-action)** — `source_type` on process actions maps to
    `digitalSourceType` in `c2pa.actions` (IPTC vocabulary); region-level marking still open.
12. **Soft binding / keyed fingerprint** for robustness (Recital 133) so provenance survives sidecar stripping/re-encode.
13. **Training/mining consent assertion** (`c2pa.training-mining`) for Art. 53 opt-out signalling.
14. **Dataset-level provenance** profile (origin, selection criteria, bias notes) for Art. 10 governance docs.

---

## 5. Phased roadmap

### Phase 0 — Truth-in-repo (P0)  ·  target: immediate
- Web validator and compose: implement or remove; no dangling references.
- Version + disclaimer cleanup.
- **Exit criterion:** every command and path in the README runs as written; CI green.

### Phase 1 — Trust you can defend (P1)  ·  target: next minor
- RFC 3161 timestamping; cert chain + revocation; tamper-evident log.
- **Exit criterion:** verification proves *who*, *what*, and a *trustworthy when*; revoked certs rejected.

### Phase 2 — C2PA interoperability (P2)  ·  target: 1–2 quarters
- ~~JUMBF + CBOR + COSE_Sign1; standard assertions~~ **Done (detached)**
- Ingredient chains for multi-step pipelines
- **Exit criterion:** manifests validate in an independent C2PA validator (e.g. `c2patool`) with documented trust setup

### Phase 3 — AI Act feature-completeness (P3)  ·  target: ongoing
- Art. 50 marking + robust soft binding; training-mining consent; dataset governance profiles.
- **Exit criterion:** AI-generated outputs are machine-detectable and robust; opt-out + dataset provenance representable.

---

## 6. Traceability matrix

| Requirement | Source | Status | Roadmap item |
|-------------|--------|--------|--------------|
| Hard binding to content | C2PA hash assertions | OK (custom) | #8 |
| Standardized assertions/actions | C2PA `c2pa.actions` | Missing | #8 |
| Ingredient/provenance chain | C2PA ingredients | Missing | #9 |
| JUMBF/CBOR/COSE packaging | C2PA core | **Detached `.c2pa`** | #8 |
| Trusted timestamp | C2PA `sigTst` / AI Act Art. 12 | Missing | #5 |
| Revocation & chain trust | C2PA trust model | Missing | #6 |
| Data provenance analysis | AI Act Art. 10 | Partial | #14 |
| Continuous lifecycle logging | AI Act Art. 12 | Partial | #5, #7 |
| Synthetic-content marking | AI Act Art. 50 | **Partial** (per-action `digitalSourceType`) | #11, #12 |
| Robust, hard-to-remove mark | AI Act Recital 133 | Missing | #12 |
| Training-data transparency / opt-out | AI Act Art. 53 | Missing | #13 |
| PHI minimization | Good practice / privacy | OK | — |

---

*Generated as a review artifact. Section §3.4 reflects the repository state at the time of writing and should be
re-checked if the `web/` package is restored.*
