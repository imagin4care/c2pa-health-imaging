# Robust Fingerprint Retrieval Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the pixel-modifying Fourier-Mellin watermark with a passive keyed fingerprint: derive a transform-invariant 64-bit code from the unmodified image, HMAC it with the company secret, and use it as the provenance-repository key.

**Architecture:** A descriptor pipeline (FFT magnitude → log-polar resample → FFT along both axes → coarse coefficients → median-thresholded 64-bit code with per-bit confidences) gives invariance to translation, rotation, uniform scale, and moderate crop, while shear/anisotropic scale flips high-confidence bits so lookups fail closed. Query-time tolerance comes from best-first enumeration over flip-subsets of the 12 weakest bits, probing the exact-match repository per candidate HMAC key.

**Tech Stack:** Python ≥3.10, numpy, scipy (`scipy.ndimage`, new dependency), pydicom, existing `c2pa_health_imaging` signing/verification, pytest.

**Spec:** `docs/superpowers/specs/2026-08-05-robust-fingerprint-design.md`

## Global Constraints

- Work happens in `enterprise/` (package `c2pa_health_enterprise`). Run tests from `enterprise/`: `python -m pytest tests/ -v` (pytest ini sets `pythonpath = ["src", "../src", ".."]`).
- The affine case must fail **closed**: `None`, never a wrong record.
- `ProvenanceRepository` protocol and both implementations move **verbatim** — keys stay opaque strings.
- Constants copied from spec: canonical size 256×256; 64 angles over [0, π); 32 log-radius bins over the 0.05–0.45 mid-band; 8×8 coarse coefficients → 64-bit code; k = 12 weak bits; probe cap 4096.
- HMAC: `HMAC-SHA256(project_secret, project_id || 0x00 || code_be64)`, hex digest is the repository key.
- No pixel data is ever modified.
- Commit after each task with the `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>` trailer.

---

### Task 1: Remove the watermark module, seed the fingerprint package, add scipy

**Files:**
- Delete: `enterprise/src/c2pa_health_enterprise/watermark/` (all of it: `__init__.py`, `durable.py`, `lsb.py`, `fmt/`), `enterprise/tests/test_watermark.py`
- Create: `enterprise/src/c2pa_health_enterprise/fingerprint/__init__.py`
- Create (move): `enterprise/src/c2pa_health_enterprise/fingerprint/repository.py`
- Modify: `enterprise/pyproject.toml` (dependencies), `enterprise/tests/conftest.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: package `c2pa_health_enterprise.fingerprint` with `repository.py` exposing `ProvenanceRepository` (Protocol: `store(provenance_id: str, manifest_bytes: bytes) -> None`, `fetch(provenance_id: str) -> bytes | None`), `LocalProvenanceRepository(root)`, `CloudProvenanceRepository(base_url, api_key)`. Test fixtures `phantom_volume` (session, `np.int16` array of shape `(40, 256, 256)` with anisotropic structure) and `phantom_dicom` (per-test multi-frame DICOM path).

- [ ] **Step 1: Move repository.py and delete the watermark module**

```bash
cd enterprise
git mv src/c2pa_health_enterprise/watermark/repository.py src/c2pa_health_enterprise/fingerprint_repository_tmp.py
git rm -r src/c2pa_health_enterprise/watermark tests/test_watermark.py
mkdir src/c2pa_health_enterprise/fingerprint
git mv src/c2pa_health_enterprise/fingerprint_repository_tmp.py src/c2pa_health_enterprise/fingerprint/repository.py
```

In the moved `repository.py`, update only the module docstring (line 1) and protocol docstring (line 12):

```python
"""Provenance repositories: durable storage for manifests keyed by fingerprint ID."""
```

```python
    """Stores C2PA manifest bytes keyed by the fingerprint-derived provenance ID."""
```

- [ ] **Step 2: Create the package `__init__.py`**

`enterprise/src/c2pa_health_enterprise/fingerprint/__init__.py`:

```python
"""Durable credentials: keyed robust fingerprints paired with C2PA manifests."""

from c2pa_health_enterprise.fingerprint.repository import (
    CloudProvenanceRepository,
    LocalProvenanceRepository,
    ProvenanceRepository,
)

__all__ = [
    "CloudProvenanceRepository",
    "LocalProvenanceRepository",
    "ProvenanceRepository",
]
```

(Descriptor/service exports are added by Tasks 2 and 4.)

- [ ] **Step 3: Add scipy to the enterprise dependencies**

In `enterprise/pyproject.toml`, `[project] dependencies`, after the numpy line, add:

```toml
    "scipy>=1.10,<2",
```

- [ ] **Step 4: Update test fixtures in `enterprise/tests/conftest.py`**

Replace the `phantom_volume` fixture (a centered Gaussian is rotationally symmetric — it would make the rotation test vacuous and the affine test unfairly easy) and rename `watermarkable_dicom` → `phantom_dicom`:

```python
@pytest.fixture(scope="session")
def phantom_volume() -> np.ndarray:
    """Clinical-scale synthetic volume with anisotropic structure, 40x256x256 int16."""
    rng = np.random.default_rng(seed=11)
    h = w = 256
    yy, xx = np.mgrid[:h, :w]
    body = 900.0 * np.exp(-((yy - h / 2) ** 2 + (xx - w / 2) ** 2) / (2 * (h / 3.5) ** 2))
    # Off-center anisotropic features give the spectrum angular content, so
    # rotation genuinely permutes the descriptor and shear genuinely breaks it.
    ellipse = 400.0 * ((((yy - 96) / 18.0) ** 2 + ((xx - 150) / 44.0) ** 2) < 1.0)
    lesion = 300.0 * ((((yy - 170) / 30.0) ** 2 + ((xx - 90) / 12.0) ** 2) < 1.0)
    gradient = 0.8 * xx + 0.3 * yy
    base = body + ellipse + lesion + gradient
    slices = [
        np.clip(base * (0.8 + 0.4 * z / 39) + rng.normal(0, 25, (h, w)) + 150, 0, None)
        for z in range(40)
    ]
    return np.stack(slices).astype(np.int16)


@pytest.fixture()
def phantom_dicom(tmp_path: Path, phantom_volume: np.ndarray) -> Path:
    """Multi-frame DICOM of the phantom volume."""
    ds = make_test_dataset(phantom_volume[0])
    ds.NumberOfFrames = phantom_volume.shape[0]
    ds.Rows = phantom_volume.shape[1]
    ds.Columns = phantom_volume.shape[2]
    ds.PixelData = phantom_volume.astype("<i2").tobytes()
    ds.PixelRepresentation = 1
    path = tmp_path / "volume.dcm"
    save_test_dataset(ds, str(path))
    return path
```

Everything else in conftest (`managed_ca`, `dicom_file`, `trust_anchor_file`, the sys.path block) stays as is.

- [ ] **Step 5: Install and verify the suite is green without the watermark**

```bash
cd enterprise
pip install -e ".[dev]"
python -m pytest tests/ -v
```

Expected: all remaining tests pass (`test_api.py`, `test_pki.py`, `test_reporting.py`); zero collection errors (confirms nothing else imported `watermark`).

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "Remove pixel watermarking; seed fingerprint package

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

### Task 2: Invariant descriptor (`descriptor.py`)

**Files:**
- Create: `enterprise/src/c2pa_health_enterprise/fingerprint/descriptor.py`
- Create: `enterprise/tests/test_fingerprint.py` (descriptor section)
- Modify: `enterprise/src/c2pa_health_enterprise/fingerprint/__init__.py`

**Interfaces:**
- Consumes: `phantom_volume` fixture from Task 1.
- Produces:
  - `compute_fingerprint(pixels: np.ndarray) -> Fingerprint` — accepts 2-D slice or 3-D volume.
  - `Fingerprint` frozen dataclass: `code: int` (64-bit), `confidences: np.ndarray` shape `(64,)` floats in [0, 1]; `bit(i) -> int`.
  - `FingerprintError(ValueError)`.
  - Constants: `CODE_BITS = 64`, `CANONICAL_SIZE = 256`, `N_ANGLES = 64`, `N_RADII = 32`, `INNER_FRAC = 0.05`, `OUTER_FRAC = 0.45`, `CODE_GRID = 8`.

- [ ] **Step 1: Write the failing descriptor tests**

Create `enterprise/tests/test_fingerprint.py`:

```python
from __future__ import annotations

import numpy as np
import pytest
from scipy import ndimage

from c2pa_health_enterprise.fingerprint import (
    FingerprintError,
    compute_fingerprint,
)

WEAK_BITS = 12


# --- distortion helpers (in-plane, applied per slice) -----------------------


def _per_slice(volume: np.ndarray, fn) -> np.ndarray:
    return np.stack([np.clip(fn(s.astype(np.float64)), 0, None) for s in volume]).astype(
        np.int16
    )


def _resample(volume: np.ndarray, factor) -> np.ndarray:
    return _per_slice(volume, lambda s: ndimage.zoom(s, factor, order=1))


def _rotate_translate(volume: np.ndarray) -> np.ndarray:
    def fn(s):
        rotated = ndimage.rotate(s, 12.0, reshape=False, order=1)
        return ndimage.shift(rotated, (10.0, 6.0), order=1)

    return _per_slice(volume, fn)


def _shear(volume: np.ndarray) -> np.ndarray:
    matrix = np.array([[1.0, 0.25], [0.0, 1.0]])
    return _per_slice(volume, lambda s: ndimage.affine_transform(s, matrix, order=1))


def _stretch(volume: np.ndarray) -> np.ndarray:
    return _per_slice(volume, lambda s: ndimage.zoom(s, (1.0, 1.3), order=1))


def _crop(volume: np.ndarray) -> np.ndarray:
    margin = int(0.15 * volume.shape[1])
    return volume[:, margin:-margin, margin:-margin].copy()


# --- code-level analysis helpers --------------------------------------------


def _flipped_bits(a: int, b: int) -> set[int]:
    return {i for i in range(64) if ((a >> i) & 1) != ((b >> i) & 1)}


def _weakest_bits(fingerprint, k: int = WEAK_BITS) -> set[int]:
    return set(np.argsort(fingerprint.confidences, kind="stable")[:k].tolist())


# --- descriptor tests --------------------------------------------------------


def test_fingerprint_is_deterministic(phantom_volume: np.ndarray):
    a = compute_fingerprint(phantom_volume)
    b = compute_fingerprint(phantom_volume)
    assert a.code == b.code
    assert np.array_equal(a.confidences, b.confidences)
    assert a.confidences.shape == (64,)


def test_code_survives_resampling(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    for factor in (180 / 256, 320 / 256):
        query = compute_fingerprint(_resample(phantom_volume, factor))
        flips = _flipped_bits(original.code, query.code)
        # Every flipped bit must be reachable by weak-bit enumeration at query time.
        assert flips <= _weakest_bits(query), (
            f"factor {factor}: flips {sorted(flips)} not all within the "
            f"{WEAK_BITS} weakest bits {sorted(_weakest_bits(query))}"
        )


def test_code_survives_rotation_translation(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    query = compute_fingerprint(_rotate_translate(phantom_volume))
    flips = _flipped_bits(original.code, query.code)
    assert flips <= _weakest_bits(query)


def test_code_survives_moderate_crop(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    query = compute_fingerprint(_crop(phantom_volume))
    flips = _flipped_bits(original.code, query.code)
    assert flips <= _weakest_bits(query)


def test_affine_distortion_flips_strong_bits(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    for name, distorted in (
        ("shear", _shear(phantom_volume)),
        ("stretch", _stretch(phantom_volume)),
    ):
        query = compute_fingerprint(distorted)
        flips = _flipped_bits(original.code, query.code)
        # At least one strong (non-enumerable) bit must flip so lookup fails closed.
        assert not flips <= _weakest_bits(query), f"{name} stayed within weak bits"


def test_degenerate_images_raise(phantom_volume: np.ndarray):
    with pytest.raises(FingerprintError):
        compute_fingerprint(np.zeros((64, 64)))
    with pytest.raises(FingerprintError):
        compute_fingerprint(np.zeros((2, 16, 16)))
    with pytest.raises(FingerprintError):
        compute_fingerprint(np.zeros((2, 2, 2, 2)))
```

- [ ] **Step 2: Run tests to verify they fail on import**

```bash
cd enterprise
python -m pytest tests/test_fingerprint.py -v
```

Expected: collection error — `ImportError: cannot import name 'compute_fingerprint'`.

- [ ] **Step 3: Implement the descriptor**

Create `enterprise/src/c2pa_health_enterprise/fingerprint/descriptor.py`:

```python
"""Robust invariant fingerprint of a medical image.

Pipeline: canonicalize -> 2-D FFT magnitude (translation falls out) ->
log-polar resample (rotation and uniform scale become axis shifts) -> FFT
magnitude over the log-polar grid (the shifts fall out) -> 8x8 coarse
coefficients -> 64-bit code thresholded against the median, with per-bit
confidence.

Shear and anisotropic scaling distort the angular axis *non-cyclically*, so
they flip high-confidence bits: a fingerprint of an affine-distorted image
does not resolve to the original record — lookups fail closed by design.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from scipy import ndimage

CANONICAL_SIZE = 256
N_ANGLES = 64
N_RADII = 32
INNER_FRAC = 0.05
OUTER_FRAC = 0.45
CODE_GRID = 8
CODE_BITS = CODE_GRID * CODE_GRID

__all__ = [
    "CANONICAL_SIZE",
    "CODE_BITS",
    "CODE_GRID",
    "Fingerprint",
    "FingerprintError",
    "compute_fingerprint",
]


class FingerprintError(ValueError):
    """Raised when an image cannot produce a stable fingerprint."""


@dataclass(frozen=True)
class Fingerprint:
    """A 64-bit invariant code plus per-bit quantization confidence."""

    code: int
    confidences: np.ndarray  # shape (CODE_BITS,), floats in [0, 1]

    def bit(self, i: int) -> int:
        return (self.code >> i) & 1


def compute_fingerprint(pixels: np.ndarray) -> Fingerprint:
    """Fingerprint a 2-D slice or 3-D volume of pixel data."""
    image = _canonicalize(np.asarray(pixels, dtype=np.float64))
    spectrum = np.abs(np.fft.fftshift(np.fft.fft2(image)))
    grid = _log_polar(spectrum)
    invariant = np.abs(np.fft.fft2(np.log1p(grid)))
    features = np.log1p(invariant[:CODE_GRID, :CODE_GRID]).ravel()
    return _quantize(features)


def _canonicalize(pixels: np.ndarray) -> np.ndarray:
    if pixels.ndim == 3:
        # In-plane transforms applied to every slice commute with the mean.
        pixels = pixels.mean(axis=0)
    if pixels.ndim != 2:
        raise FingerprintError(f"expected a 2-D or 3-D array, got {pixels.ndim}-D")
    h, w = pixels.shape
    if min(h, w) < 32:
        raise FingerprintError(f"image {h}x{w} is too small to fingerprint")
    image = ndimage.zoom(pixels, (CANONICAL_SIZE / h, CANONICAL_SIZE / w), order=1)
    std = float(image.std())
    if std == 0.0:
        raise FingerprintError("constant image has no fingerprint")
    image = (image - image.mean()) / std
    window = np.hanning(CANONICAL_SIZE)
    return image * np.outer(window, window)


def _log_polar(spectrum: np.ndarray) -> np.ndarray:
    """Sample the centered magnitude on N_ANGLES x N_RADII log-polar points."""
    center = CANONICAL_SIZE / 2.0
    max_radius = CANONICAL_SIZE / 2.0
    radii = (
        INNER_FRAC
        * max_radius
        * (OUTER_FRAC / INNER_FRAC) ** (np.arange(N_RADII) / (N_RADII - 1))
    )
    angles = np.arange(N_ANGLES) * np.pi / N_ANGLES  # magnitude is 180deg-symmetric
    rr, aa = np.meshgrid(radii, angles)
    ys = center + rr * np.sin(aa)
    xs = center + rr * np.cos(aa)
    return ndimage.map_coordinates(spectrum, [ys, xs], order=1)


def _quantize(features: np.ndarray) -> Fingerprint:
    median = float(np.median(features))
    deviation = features - median
    scale = float(np.max(np.abs(deviation)))
    if scale == 0.0:
        raise FingerprintError("degenerate spectrum: all features identical")
    confidences = np.abs(deviation) / scale
    code = 0
    for i, above in enumerate(deviation > 0):
        if above:
            code |= 1 << i
    return Fingerprint(code=code, confidences=confidences)
```

Add to `fingerprint/__init__.py` (imports at top, names into `__all__`):

```python
from c2pa_health_enterprise.fingerprint.descriptor import (
    CODE_BITS,
    Fingerprint,
    FingerprintError,
    compute_fingerprint,
)
```

with `"CODE_BITS", "Fingerprint", "FingerprintError", "compute_fingerprint"` added to `__all__`.

- [ ] **Step 4: Run the descriptor tests**

```bash
cd enterprise
python -m pytest tests/test_fingerprint.py -v
```

Expected: all 6 tests PASS.

**If an invariance test fails**, tune in this order and re-run (each knob is a module constant): (1) widen the weak budget check is NOT allowed — instead (2) drop `CODE_GRID` from 8 toward 6 (coarser features, fewer bits — update `CODE_BITS` consumers accordingly only if truly needed; prefer not), (3) raise `INNER_FRAC` to 0.08 (skip crop-sensitive lowest band), (4) lower `OUTER_FRAC` to 0.40 (skip resample-sensitive high band). **If the affine test fails** (affine survives — flips all within weak bits), strengthen sensitivity: raise `N_ANGLES` to 96 or raise `CODE_GRID`'s angular rows used (take `invariant[:CODE_GRID, :CODE_GRID]` → `invariant[:16, :4]`, keeping 64 features). Record any constant change in the module docstring reasoning. Do not proceed while any of the 6 tests fails.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "Add transform-invariant image fingerprint descriptor

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

### Task 3: Keying and candidate enumeration (`keying.py`)

**Files:**
- Create: `enterprise/src/c2pa_health_enterprise/fingerprint/keying.py`
- Modify: `enterprise/tests/test_fingerprint.py` (append keying section)
- Modify: `enterprise/src/c2pa_health_enterprise/fingerprint/__init__.py`

**Interfaces:**
- Consumes: `Fingerprint`, `CODE_BITS` from Task 2.
- Produces:
  - `derive_key(code: int, *, project_secret: str, project_id: str) -> str` — hex HMAC-SHA256 digest.
  - `candidate_codes(fingerprint: Fingerprint, *, weak_bits: int = 12, max_candidates: int = 4096) -> Iterator[int]` — best-first (ascending flipped-confidence cost), exact code always first.
  - Constants `WEAK_BITS = 12`, `MAX_PROBES = 4096`.

- [ ] **Step 1: Append failing keying tests to `enterprise/tests/test_fingerprint.py`**

```python
# --- keying tests ------------------------------------------------------------

from c2pa_health_enterprise.fingerprint import Fingerprint  # noqa: E402
from c2pa_health_enterprise.fingerprint.keying import (  # noqa: E402
    MAX_PROBES,
    candidate_codes,
    derive_key,
)

SECRET = "test-project-secret"
PROJECT = "hospital-a"


def test_derive_key_is_deterministic_and_bound_to_inputs():
    key = derive_key(42, project_secret=SECRET, project_id=PROJECT)
    assert key == derive_key(42, project_secret=SECRET, project_id=PROJECT)
    assert len(key) == 64 and all(c in "0123456789abcdef" for c in key)
    assert key != derive_key(43, project_secret=SECRET, project_id=PROJECT)
    assert key != derive_key(42, project_secret="other-secret", project_id=PROJECT)
    assert key != derive_key(42, project_secret=SECRET, project_id="other-hospital")


def _make_fingerprint(code: int) -> Fingerprint:
    # Bit i has confidence (i + 1) / 64: bit 0 is weakest, bit 63 strongest.
    return Fingerprint(code=code, confidences=(np.arange(64) + 1) / 64.0)


def test_enumeration_yields_exact_code_first():
    fingerprint = _make_fingerprint(code=0xDEADBEEF)
    assert next(candidate_codes(fingerprint)) == 0xDEADBEEF


def test_enumeration_reaches_weak_bit_flips_but_not_strong():
    fingerprint = _make_fingerprint(code=0)
    candidates = set(candidate_codes(fingerprint))
    assert len(candidates) <= MAX_PROBES
    assert (1 << 0) in candidates  # weakest bit flipped: reachable
    assert (1 << 0 | 1 << 5 | 1 << 11) in candidates  # subset of the 12 weakest
    assert (1 << 12) not in candidates  # 13th-weakest alone: out of budget
    assert (1 << 63) not in candidates  # strong bit: never enumerated


def test_enumeration_is_best_first():
    fingerprint = _make_fingerprint(code=0)
    ordered = list(candidate_codes(fingerprint))
    assert len(ordered) == len(set(ordered))  # no duplicate probes
    # Flipping only bit 0 (cheapest) must come before flipping only bit 11
    # (dearest single flip), which must come before the all-12-bit flip (dearest).
    assert ordered.index(1 << 0) < ordered.index(1 << 11)
    assert ordered[-1] == (1 << 12) - 1
```

- [ ] **Step 2: Run to verify failure**

```bash
cd enterprise
python -m pytest tests/test_fingerprint.py -v
```

Expected: `ModuleNotFoundError: No module named 'c2pa_health_enterprise.fingerprint.keying'`.

- [ ] **Step 3: Implement keying**

Create `enterprise/src/c2pa_health_enterprise/fingerprint/keying.py`:

```python
"""HMAC key derivation and weak-bit candidate enumeration.

The repository key is ``HMAC-SHA256(project_secret, project_id || 0x00 ||
code)``: without the secret an outside party can neither compute a valid
lookup key from an image nor forge one that resolves to a record.

A fingerprint is fuzzy — resampling or a moderate crop may flip a few
low-confidence bits. Rather than fuzzy-matching in the database, the query
enumerates flip-subsets of its weakest bits in best-first order (ascending
sum of flipped confidences) and probes the exact-match repository per
candidate. Affine distortion flips high-confidence bits, which enumeration
never reaches, so those lookups exhaust and fail closed.
"""

from __future__ import annotations

import hashlib
import hmac
from itertools import combinations
from typing import Iterator

import numpy as np

from c2pa_health_enterprise.fingerprint.descriptor import CODE_BITS, Fingerprint

WEAK_BITS = 12
MAX_PROBES = 4096

__all__ = ["MAX_PROBES", "WEAK_BITS", "candidate_codes", "derive_key"]


def derive_key(code: int, *, project_secret: str, project_id: str) -> str:
    """Derive the repository key for a fingerprint code under the project secret."""
    message = (
        project_id.encode("utf-8") + b"\x00" + code.to_bytes(CODE_BITS // 8, "big")
    )
    return hmac.new(project_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def candidate_codes(
    fingerprint: Fingerprint,
    *,
    weak_bits: int = WEAK_BITS,
    max_candidates: int = MAX_PROBES,
) -> Iterator[int]:
    """Yield candidate codes in decreasing likelihood.

    The exact code comes first (empty flip set, cost 0), then flip-subsets of
    the ``weak_bits`` least-confident bits by ascending total flipped
    confidence.
    """
    weakest = np.argsort(fingerprint.confidences, kind="stable")[:weak_bits]
    costs = fingerprint.confidences[weakest]
    subsets: list[tuple[float, int]] = []
    for size in range(len(weakest) + 1):
        for combo in combinations(range(len(weakest)), size):
            mask = 0
            cost = 0.0
            for j in combo:
                mask |= 1 << int(weakest[j])
                cost += float(costs[j])
            subsets.append((cost, mask))
    subsets.sort(key=lambda item: item[0])
    for _, mask in subsets[:max_candidates]:
        yield fingerprint.code ^ mask
```

Add to `fingerprint/__init__.py`:

```python
from c2pa_health_enterprise.fingerprint.keying import (
    MAX_PROBES,
    WEAK_BITS,
    candidate_codes,
    derive_key,
)
```

with `"MAX_PROBES", "WEAK_BITS", "candidate_codes", "derive_key"` added to `__all__`. In `tests/test_fingerprint.py`, the local `WEAK_BITS = 12` constant near the top can now be replaced by importing `WEAK_BITS` from the package (keep a single source of truth).

- [ ] **Step 4: Run the keying tests**

```bash
cd enterprise
python -m pytest tests/test_fingerprint.py -v
```

Expected: all descriptor + keying tests PASS (10 total).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "Add HMAC key derivation with best-first weak-bit enumeration

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

### Task 4: Durable credential service (`durable.py`) and retrieval tests

**Files:**
- Create: `enterprise/src/c2pa_health_enterprise/fingerprint/durable.py`
- Modify: `enterprise/tests/test_fingerprint.py` (append service section)
- Modify: `enterprise/src/c2pa_health_enterprise/fingerprint/__init__.py`

**Interfaces:**
- Consumes: `compute_fingerprint`, `FingerprintError` (Task 2); `candidate_codes`, `derive_key` (Task 3); `ProvenanceRepository` (Task 1); from the open core: `sign_file(path, private_key, cert, process_chain, binding_profile, cert_chain=..., tsa_url=...) -> Path` and `verify_file(path, trust_settings=...) -> VerificationResult` from `c2pa_health_imaging.dicom.signature`; `ManagedCertificateAuthority.issue_device_credential(name)` returning an object with `.private_key`, `.certificate`, `.certificate_chain`.
- Produces:
  - `DurableCredentialService(repository, *, project_secret: str, project_id: str)` with `protect_dicom(...) -> ProtectedAsset`, `lookup_provenance_id(file_path) -> str | None`, `recover_manifest(file_path, out_manifest) -> Path | None`, `verify_with_recovery(file_path, *, trust_settings=None) -> VerificationResult`.
  - `ProtectedAsset` frozen dataclass: `file_path: Path`, `manifest_path: Path`, `provenance_id: str`.

- [ ] **Step 1: Append failing service tests to `enterprise/tests/test_fingerprint.py`**

```python
# --- durable credential service tests ----------------------------------------

from pathlib import Path  # noqa: E402

from c2pa_health_imaging.binding import VerificationStatus  # noqa: E402
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings  # noqa: E402
from tests.dicom.helpers import make_test_dataset, save_test_dataset  # noqa: E402

from c2pa_health_enterprise.fingerprint import (  # noqa: E402
    DurableCredentialService,
    LocalProvenanceRepository,
)
from c2pa_health_enterprise.pki.ca import ManagedCertificateAuthority  # noqa: E402


@pytest.fixture()
def service(tmp_path: Path) -> DurableCredentialService:
    return DurableCredentialService(
        LocalProvenanceRepository(tmp_path / "repo"),
        project_secret=SECRET,
        project_id=PROJECT,
    )


def _protect(service, managed_ca, dicom_path):
    credential = managed_ca.issue_device_credential("pacs-gw-01")
    return service.protect_dicom(
        dicom_path,
        credential.private_key,
        credential.certificate,
        cert_chain=credential.certificate_chain,
    )


def _save_volume(volume: np.ndarray, path: Path) -> Path:
    ds = make_test_dataset(volume[0])
    ds.NumberOfFrames = volume.shape[0]
    ds.Rows = volume.shape[1]
    ds.Columns = volume.shape[2]
    ds.PixelData = volume.astype("<i2").tobytes()
    ds.PixelRepresentation = 1
    save_test_dataset(ds, str(path))
    return path


def test_protect_does_not_modify_pixels(
    service, managed_ca, phantom_dicom, phantom_volume
):
    import pydicom

    _protect(service, managed_ca, phantom_dicom)
    assert np.array_equal(
        pydicom.dcmread(str(phantom_dicom)).pixel_array, phantom_volume
    )


def test_lookup_unmodified_image(service, managed_ca, phantom_dicom):
    protected = _protect(service, managed_ca, phantom_dicom)
    assert service.lookup_provenance_id(phantom_dicom) == protected.provenance_id


def test_lookup_resampled_image(
    service, managed_ca, phantom_dicom, phantom_volume, tmp_path
):
    protected = _protect(service, managed_ca, phantom_dicom)
    for factor in (180 / 256, 320 / 256):
        query = _save_volume(
            _resample(phantom_volume, factor), tmp_path / f"resampled_{factor:.2f}.dcm"
        )
        assert service.lookup_provenance_id(query) == protected.provenance_id


def test_lookup_rotated_translated_image(
    service, managed_ca, phantom_dicom, phantom_volume, tmp_path
):
    protected = _protect(service, managed_ca, phantom_dicom)
    query = _save_volume(_rotate_translate(phantom_volume), tmp_path / "moved.dcm")
    assert service.lookup_provenance_id(query) == protected.provenance_id


def test_lookup_cropped_image(
    service, managed_ca, phantom_dicom, phantom_volume, tmp_path
):
    protected = _protect(service, managed_ca, phantom_dicom)
    query = _save_volume(_crop(phantom_volume), tmp_path / "cropped.dcm")
    assert service.lookup_provenance_id(query) == protected.provenance_id


def test_affine_transformed_image_is_not_retrieved(
    service, managed_ca, phantom_dicom, phantom_volume, tmp_path
):
    _protect(service, managed_ca, phantom_dicom)
    for name, distorted in (
        ("shear", _shear(phantom_volume)),
        ("stretch", _stretch(phantom_volume)),
    ):
        query = _save_volume(distorted, tmp_path / f"{name}.dcm")
        assert service.lookup_provenance_id(query) is None, f"{name} resolved a record"


def test_wrong_secret_finds_nothing(managed_ca, phantom_dicom, tmp_path):
    repo = LocalProvenanceRepository(tmp_path / "repo")
    owner = DurableCredentialService(
        repo, project_secret=SECRET, project_id=PROJECT
    )
    _protect(owner, managed_ca, phantom_dicom)
    intruder = DurableCredentialService(
        repo, project_secret="not-the-secret", project_id=PROJECT
    )
    assert intruder.lookup_provenance_id(phantom_dicom) is None


def test_durable_credentials_survive_sidecar_stripping(
    tmp_path: Path,
    managed_ca: ManagedCertificateAuthority,
    phantom_dicom: Path,
    trust_anchor_file: Path,
):
    service = DurableCredentialService(
        LocalProvenanceRepository(tmp_path / "repo"),
        project_secret=SECRET,
        project_id=PROJECT,
    )
    protected = _protect(service, managed_ca, phantom_dicom)
    trust = build_c2pa_trust_settings(trust_cert=[trust_anchor_file])

    assert (
        service.verify_with_recovery(protected.file_path, trust_settings=trust).status
        == VerificationStatus.VALID
    )

    # Simulate a non-compliant PACS stripping the sidecar.
    protected.manifest_path.unlink()
    recovered = service.verify_with_recovery(protected.file_path, trust_settings=trust)
    assert recovered.status == VerificationStatus.VALID
    assert service.lookup_provenance_id(protected.file_path) == protected.provenance_id
```

- [ ] **Step 2: Run to verify failure**

```bash
cd enterprise
python -m pytest tests/test_fingerprint.py -v
```

Expected: `ImportError: cannot import name 'DurableCredentialService'`.

- [ ] **Step 3: Implement the service**

Create `enterprise/src/c2pa_health_enterprise/fingerprint/durable.py`:

```python
"""Durable credential workflow: fingerprint -> sign -> recover.

Nothing is written into the pixels. The image's own invariant fingerprint,
keyed with the project secret, is the identifier under which the signed
manifest is archived. If a non-compliant viewer or PACS strips the ``.c2pa``
sidecar, the record is found again by recomputing the fingerprint — robust
to resampling, in-plane rotation/translation, and moderate cropping, and
failing closed under general affine distortion or the wrong secret.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pydicom
from c2pa_health_imaging.binding import VerificationResult
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.dicom.signature import sign_file, verify_file
from c2pa_health_imaging.process_chain import ProcessChain

from c2pa_health_enterprise.fingerprint.descriptor import (
    FingerprintError,
    compute_fingerprint,
)
from c2pa_health_enterprise.fingerprint.keying import candidate_codes, derive_key
from c2pa_health_enterprise.fingerprint.repository import ProvenanceRepository

__all__ = ["DurableCredentialService", "ProtectedAsset"]


@dataclass(frozen=True)
class ProtectedAsset:
    """Result of protecting a DICOM file with fingerprint + detached manifest."""

    file_path: Path
    manifest_path: Path
    provenance_id: str


class DurableCredentialService:
    """Registers image fingerprints so provenance survives sidecar stripping.

    The project secret is what makes lookup keys uncomputable and unforgeable
    by anyone else; it must be held by the enterprise service, never shipped
    with the images.
    """

    def __init__(
        self,
        repository: ProvenanceRepository,
        *,
        project_secret: str,
        project_id: str,
    ) -> None:
        self._repository = repository
        self._project_secret = project_secret
        self._project_id = project_id

    def protect_dicom(
        self,
        file_path: str | Path,
        private_key: Any,
        cert: Any,
        *,
        cert_chain: list | None = None,
        process_chain: ProcessChain | None = None,
        binding_profile: BindingProfile | None = None,
        tsa_url: str | None = None,
        out_path: str | Path | None = None,
    ) -> ProtectedAsset:
        """Sign the unmodified file and archive its manifest under the fingerprint key."""
        file_path = Path(file_path)
        target = Path(out_path) if out_path else file_path
        if target != file_path:
            shutil.copyfile(file_path, target)

        ds = pydicom.dcmread(str(target))
        fingerprint = compute_fingerprint(ds.pixel_array)
        provenance_id = derive_key(
            fingerprint.code,
            project_secret=self._project_secret,
            project_id=self._project_id,
        )
        manifest_path = sign_file(
            target,
            private_key,
            cert,
            process_chain,
            binding_profile,
            cert_chain=cert_chain,
            tsa_url=tsa_url,
        )
        self._repository.store(provenance_id, manifest_path.read_bytes())
        return ProtectedAsset(
            file_path=target,
            manifest_path=manifest_path,
            provenance_id=provenance_id,
        )

    def lookup_provenance_id(self, file_path: str | Path) -> str | None:
        """Resolve a DICOM file to its stored provenance id, or None."""
        found = self._lookup(pydicom.dcmread(str(file_path)).pixel_array)
        return found[0] if found is not None else None

    def recover_manifest(
        self,
        file_path: str | Path,
        out_manifest: str | Path,
    ) -> Path | None:
        """Restore a stripped sidecar manifest from the repository via the fingerprint."""
        found = self._lookup(pydicom.dcmread(str(file_path)).pixel_array)
        if found is None:
            return None
        out = Path(out_manifest)
        out.write_bytes(found[1])
        return out

    def verify_with_recovery(
        self,
        file_path: str | Path,
        *,
        trust_settings: Any = None,
    ) -> VerificationResult:
        """Verify a DICOM file, transparently recovering the manifest if stripped."""
        file_path = Path(file_path)
        sidecar = Path(str(file_path) + ".c2pa")
        if not sidecar.exists():
            self.recover_manifest(file_path, sidecar)
        return verify_file(file_path, trust_settings=trust_settings)

    def _lookup(self, pixels: np.ndarray) -> tuple[str, bytes] | None:
        """Probe the repository over candidate codes; first hit wins."""
        try:
            fingerprint = compute_fingerprint(pixels)
        except FingerprintError:
            return None
        for code in candidate_codes(fingerprint):
            key = derive_key(
                code,
                project_secret=self._project_secret,
                project_id=self._project_id,
            )
            manifest_bytes = self._repository.fetch(key)
            if manifest_bytes is not None:
                return key, manifest_bytes
        return None
```

Add to `fingerprint/__init__.py`:

```python
from c2pa_health_enterprise.fingerprint.durable import (
    DurableCredentialService,
    ProtectedAsset,
)
```

with `"DurableCredentialService", "ProtectedAsset"` added to `__all__`.

- [ ] **Step 4: Run the full fingerprint suite**

```bash
cd enterprise
python -m pytest tests/test_fingerprint.py -v
```

Expected: all tests PASS (18 total). The affine service test exercises the full 4096-probe exhaustion twice — it is the slowest test; anything under ~30 s is fine (`LocalProvenanceRepository.fetch` is a path check).

- [ ] **Step 5: Run the whole enterprise suite**

```bash
cd enterprise
python -m pytest tests/ -v
```

Expected: everything green.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "Add fingerprint-based durable credential service

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```

---

### Task 5: Documentation and metadata

**Files:**
- Modify: `enterprise/README.md` (section 2, lines 34–114)
- Modify: `enterprise/pyproject.toml` (description, keywords)
- Modify: `docs/EDITIONS.md` (line 27 table row, line 35)
- Modify: `docs/COMPLIANCE_ROADMAP.md` (lines 90, 138)

**Interfaces:**
- Consumes: final public API from Tasks 1–4.
- Produces: docs describing fingerprint-based recovery; no code.

- [ ] **Step 1: Rewrite README section 2**

Replace everything from `### 2. Durable credentials — keyed Fourier-Mellin watermark + C2PA (...)` (line 34) through the paragraph ending `...targets the hosted repository.` (line 114) with:

````markdown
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
with images.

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

Because nothing is embedded, there is nothing to remove: releasing a clean study
is just not registering it, and re-protecting a volume never stacks marks.
`CloudProvenanceRepository` targets the hosted repository; note that lookup
issues up to 4096 key probes, which is free against the local repository but
argues for a batch-probe endpoint before using enumeration against the hosted
service.
````

- [ ] **Step 2: Update enterprise/pyproject.toml metadata**

- In `description`, replace `durable watermark credentials` with `durable fingerprint credentials`.
- In `keywords`, replace `"watermark"` with `"fingerprint"`.

- [ ] **Step 3: Update docs/EDITIONS.md**

Line 27, replace the row:

```markdown
| **Durable credentials (fingerprint + C2PA)** | Sidecar manifests can be stripped by non-compliant DICOM viewers or PACS re-saves. A keyed transform-invariant fingerprint of the unmodified pixel data lets the service look up the original provenance record in a secure repository — no pixels are modified. | `enterprise/fingerprint/` |
```

Line 35, replace `(watermarks)` with `(fingerprints)`.

- [ ] **Step 4: Update docs/COMPLIANCE_ROADMAP.md**

Line 90: replace `there is no watermark or soft binding, so the provenance mark is not "robust and difficult to remove".` with `the open core has no soft binding, so provenance does not survive sidecar stripping (the enterprise fingerprint service addresses this).`

Line 138: replace `12. **Soft binding / watermark** for robustness (Recital 133) so marks survive sidecar stripping/re-encode.` with `12. **Soft binding / keyed fingerprint** for robustness (Recital 133) so provenance survives sidecar stripping/re-encode.`

- [ ] **Step 5: Full verification**

```bash
cd enterprise
python -m pytest tests/ -v
python -m ruff check src tests
python -m mypy src
```

Expected: tests green; ruff clean; mypy clean (fix any signature/annotation nits it raises in the new modules).

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "Document fingerprint-based durable credentials

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>"
```
