from pathlib import Path

import nibabel as nib
import numpy as np


def make_test_nifti(path: Path, data: np.ndarray | None = None) -> Path:
    if data is None:
        data = np.arange(8, dtype=np.float32).reshape(2, 2, 2)
    img = nib.Nifti1Image(data, affine=np.eye(4))
    nib.save(img, str(path))
    return path
