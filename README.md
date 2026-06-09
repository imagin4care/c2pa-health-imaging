# c2pa-health-imaging-extension

Semantic C2PA bindings for health imaging formats, with **C2PA Health Imaging Semantic Binding Profiles** for technical equivalence checks.

## Semantic binding profiles

A **C2PA Health Imaging Semantic Binding Profile** defines a deterministic hash over pixel data and selected metadata so a C2PA assertion can attest that an image still matches a claimed technical meaning.

These are **not**:

- DICOM profiles (for example, SOP Class or application profiles)
- C2PA manifest profiles or trust lists
- Statements of clinical intent, diagnosis, or user purpose

Initial scope:

- **stored-pixel** semantic binding profile — canonical decoded pixel values
- **quantitative** semantic binding profile — pixel values plus metadata that changes how values are interpreted (for example, rescale slope and intercept)
- **geometry** semantic binding profile — pixel values plus metadata that defines spatial layout (for example, orientation and spacing)
- Sidecar C2PA assertions

Later scope:

- NIfTI
- NRRD
- Native C2PA embedding
