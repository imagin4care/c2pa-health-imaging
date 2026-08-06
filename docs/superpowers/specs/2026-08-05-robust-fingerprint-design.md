# Robust Fingerprint Retrieval — Design

**Date:** 2026-08-05
**Status:** Approved
**Replaces:** the Fourier-Mellin pixel watermark in `c2pa_health_enterprise.watermark`

## Problem

The durable-credential workflow currently embeds a keyed watermark into DICOM
pixel data so a stripped `.c2pa` sidecar can be recovered. Modifying clinical
pixels is undesirable. Replace embedding with a **passive fingerprint**: derive
a robust signature from the unmodified image, bind it to the company secret,
and use it as the database key for the provenance record.

## Requirements

Retrieval of the stored record must succeed/fail as follows:

| Query image                                   | Expected   |
| --------------------------------------------- | ---------- |
| Unmodified                                    | retrieved  |
| Resampled (bilinear resize, up and down)      | retrieved  |
| Rotated + translated (in-plane)               | retrieved  |
| Moderate border crop (~15% per side)          | retrieved  |
| General affine (shear / anisotropic scale)    | **None**   |

The affine case must fail *closed*: no record, not a wrong record.

Security: without the company secret, an outside party can neither compute a
valid lookup key from an image nor forge a key that resolves to a record.

## Approach

A **log-polar Fourier invariant code** with **HMAC-keyed exact lookup** and
**weak-bit candidate enumeration**.

### Descriptor pipeline (`fingerprint/descriptor.py`)

1. **Canonicalize.** 3-D volumes are reduced by mean-intensity projection
   (in-plane transforms applied to every slice commute with the mean). Resize
   to 256×256 (bilinear), normalize intensity to zero mean / unit variance,
   apply a Hann window (suppresses frame-edge energy so translation and crop
   perturb the spectrum minimally).
2. **Translation invariance.** 2-D FFT magnitude, DC-centered.
3. **Log-polar resampling.** Sample the magnitude on 64 angles over [0, π)
   (spectrum is conjugate-symmetric) × 32 log-radius bins spanning the
   0.05–0.45 mid-band of the half-spectrum. Image rotation is now a cyclic
   shift along the angle axis; uniform scale is a shift along log-radius.
4. **Rotation/scale invariance.** FFT-magnitude along both log-polar axes.
   Shear and anisotropic scaling distort the angular structure
   *non-cyclically*, so they are not absorbed — this is what makes the
   affine case fail, by construction rather than by an explicit check.
5. **Quantize.** Keep the 8×8 lowest-frequency invariant coefficients
   (coarse features survive moderate crops), log-scale them, threshold each
   against the median of the 64 → a 64-bit code. Per-bit confidence is the
   coefficient's distance from the threshold.

Output: `Fingerprint(code: int, confidences: ndarray[64])`.

### Keying and lookup (`fingerprint/keying.py`)

- **DB key derivation:** `HMAC-SHA256(project_secret, project_id || code_be64)`
  → hex digest. This is the `provenance_id` handed to `ProvenanceRepository`.
- **Candidate enumeration:** at query time, take the k = 12 least-confident
  bits and enumerate flip-subsets in order of decreasing likelihood (sum of
  flipped confidences ascending — a best-first walk, not 4096 blind probes).
  HMAC each candidate code, probe the repository, return on first hit; `None`
  when candidates are exhausted. Cap total probes at 4096.
- Affine distortion flips *high-confidence* bits, which enumeration never
  reaches → lookup exhausts and returns `None`.

### Service (`fingerprint/durable.py`)

`DurableCredentialService` reworked:

- `protect_dicom(...)` — signs the **unmodified** file (no pixel writes, so
  embed-before-sign ordering disappears), computes the fingerprint, stores
  the manifest bytes under the HMAC key. Returns `ProtectedAsset` (unchanged
  shape; `provenance_id` is now the HMAC hex).
- `lookup_provenance_id(file_path) -> str | None` — descriptor + enumeration
  against the repository. (Replaces `extract_provenance_id`.)
- `recover_manifest`, `verify_with_recovery` — same contract as today, built
  on `lookup_provenance_id`.
- `unprotect_dicom` — **deleted**; nothing is embedded.
- `WatermarkCapacityError` — deleted; any image ≥ 64×64 fingerprints fine
  (resize handles size). No capacity concept remains.

### Repository

`ProvenanceRepository` protocol and both implementations move to
`fingerprint/repository.py` **unchanged** — keys were opaque strings before
and remain opaque strings.

Note: enumeration performs up to ~4096 `fetch` probes. Free for
`LocalProvenanceRepository` (a path check); for `CloudProvenanceRepository` a
batch-probe endpoint is the right fix but is **out of scope** here.

## Module layout

```
enterprise/src/c2pa_health_enterprise/fingerprint/
    __init__.py       # public API: DurableCredentialService, ProtectedAsset,
                      # compute_fingerprint, derive_key, repositories
    descriptor.py     # pipeline steps 1–5 → Fingerprint
    keying.py         # HMAC key derivation + weak-bit enumeration
    repository.py     # moved verbatim from watermark/
    durable.py        # DurableCredentialService
```

`watermark/` (lsb.py, fmt/, durable.py, repository.py) and
`tests/test_watermark.py` are **deleted**. No other enterprise module imports
`watermark` (verified), so only docs need repointing: the watermark mentions in
`enterprise/README.md`, `enterprise/pyproject.toml` description/keywords, and
`docs/EDITIONS.md` / `docs/COMPLIANCE_ROADMAP.md` are updated to describe
fingerprint-based recovery.

## Error handling

- Non-DICOM / unreadable input: existing pydicom errors propagate.
- Degenerate images (constant pixels → zero spectrum): descriptor raises
  `FingerprintError(ValueError)`; `protect_dicom` propagates it, lookup
  paths return `None`.
- Repository misses fail closed (`None`) at every level, as today.

## Testing (`enterprise/tests/test_fingerprint.py`)

Uses the session `phantom_volume` fixture, enriched with off-center anisotropic
structure (ellipses/gradients) so the spectrum has angular content — a pure
centered Gaussian is rotation-symmetric and would make the rotation test
vacuous and the affine test unfairly easy.

Distortions via `scipy.ndimage` (rotate, zoom, affine_transform), applied
per-slice; then the volume is re-saved as DICOM and queried.

1. **Unmodified** → `lookup_provenance_id` returns the stored id.
2. **Resampled** 256→180 and 256→320, bilinear → retrieved.
3. **Rotated 12° + translated 10 px** → retrieved.
4. **Affine** (shear 0.25; separately anisotropic scale 1.0×1.3) → `None`.
5. **Cropped** central 70% (≈15% border loss per side) → retrieved.

Plus unit tests: descriptor invariance at the code level (Hamming distance of
codes under each transform — allowed transforms ≪ 12 weak-bit budget, affine
≫), key derivation determinism, enumeration ordering, degenerate-input error.

End-to-end: `recover_manifest` restores a deleted sidecar and
`verify_with_recovery` then verifies, mirroring today's workflow test.

## Dependencies

numpy (present), scipy (`scipy.ndimage`, `scipy.fft`) — added to the
enterprise package if not already a dependency.

## Out of scope

- Batch-probe endpoint for the cloud repository.
- Robustness beyond the five cases (heavy crop, JPEG artifacts, occlusion).
- Migration of records keyed by old watermark UUIDs.
