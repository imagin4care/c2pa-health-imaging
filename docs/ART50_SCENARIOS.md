# AI Act Article 50 — Medical Imaging Scenarios

> Input document for designing Article 50 (synthetic-content marking) support in
> `c2pa-health-imaging`. Companion to [AI_ACT.md](./AI_ACT.md) and roadmap items #11/#12 in
> [COMPLIANCE_ROADMAP.md](./COMPLIANCE_ROADMAP.md).
>
> Legal anchors used below:
> - **Art. 50(2)** — providers of AI systems generating synthetic image content must mark outputs
>   machine-readably as artificially generated or manipulated. **Exemption:** systems performing an
>   "assistive function for standard editing" that do "not substantially alter the input data" .
> - **Art. 50(4)** — deployers of deep fakes must disclose that content is artificially generated
>   or manipulated.
> - **Recital 133** — marking must be reliable, interoperable, robust, hard to remove.

15 scenarios in four groups: (A) acquisition & reconstruction, (B) synthesis & translation,
(C) integrity & deep fakes, (D) downstream lifecycle.

---

## A. AI inside acquisition and reconstruction (the exemption boundary)

### 1. Deep-learning CT reconstruction on a low-dose scanner
A hospital runs low-dose chest CT with vendor DL reconstruction (e.g. GE TrueFidelity, Canon
AiCE) instead of iterative reconstruction. Every pixel the radiologist sees was produced by a
trained network, yet clinically it is treated as "the scan". This sits exactly on the Art. 50(2)
exemption line: vendors will argue "assistive, no substantial alteration"; regulators may not,
because DL recon can hallucinate or smooth away structure. **Marking need:** record the recon
step with software/version and a source-type classification, even if the file is not flagged
"AI-generated" as a whole — the manifest must be able to say *assistive AI processing, input
substantially preserved*.

### 2. Accelerated MRI with deep-learning k-space reconstruction
A center cuts MRI scan time 4× by undersampling k-space and reconstructing with a DL model.
Published fastMRI evaluations show such models can fabricate plausible anatomy that was never
measured. Unlike scenario 1, the network is *filling in missing data*, which is much harder to
call "not substantially altering the input". **Marking need:** distinguish "AI processed
measured data" from "AI inferred unmeasured data" — a per-action severity, not a binary flag.

### 3. AI denoising of pediatric low-dose PET
To cut radiation dose for children, a clinic acquires PET at 25% dose and restores image quality
with an AI denoiser. The diagnostic value (lesion uptake) now depends partly on model behavior.
**Marking need:** the denoise action must carry the model identity and a machine-readable
"AI-manipulated" classification so a later reader (or an AI-training pipeline) can filter or
weight these images.

### 4. Generative metal-artifact reduction in CT
A patient with a hip implant gets a pelvic CT; a generative model inpaints the streak-corrupted
region. Part of the image is now *synthesized content in a diagnostic area* — clearly
"manipulated" under Art. 50(2), and clinically dangerous if forgotten. **Marking need:**
region-level marking (which slices/areas were inpainted), not just a file-level flag.

### 5. AI motion correction in cardiac MRI
Free-breathing cardiac MRI is retrospectively corrected by a model that re-estimates and warps
frames. Geometry (used for measurements like ejection fraction) is altered. **Marking need:**
declare geometric manipulation and preserve the pre-correction binding hash as an ingredient, so
"measured" vs "corrected" versions are cryptographically distinguishable.

## B. Fully synthetic and cross-modality content (unambiguous Art. 50(2))

### 6. Synthetic CT from MRI for radiotherapy planning
An MRI-only radiotherapy workflow generates a pseudo-CT from MRI for dose calculation. The "CT"
was never acquired — it is 100% model output, stored in the PACS looking like a real CT series.
If it leaks unlabeled into an archive or a training set, someone will treat it as ground truth.
**Marking need:** file-level "fully AI-generated" (`trainedAlgorithmicMedia`), robust enough to
survive PACS routing — the canonical hard case for sidecar strippability.

### 7. GAN-generated mammograms for training-data augmentation
A vendor synthesizes rare-pathology mammograms to balance a training dataset. Art. 50(2) requires
machine-readable marking; good ML hygiene requires it too (synthetic data recursively contaminating
future models). **Marking need:** marking must survive DICOM→PNG/NIfTI conversion and dataset
repackaging — provenance at dataset scale, thousands of files.

### 8. Cross-modality translation to feed another AI tool
A stroke-triage tool requires a sequence the site didn't acquire, so a model synthesizes T2-FLAIR
from T1. The synthetic series exists only as input for another AI system, but it is stored
alongside real series. **Marking need:** machine-readable marking that *downstream AI tools* can
check before consuming an image — machine-to-machine disclosure, not just human disclosure.

### 9. Generative defacing for anonymization
Before sharing head MRIs for research, a site runs generative defacing that replaces facial voxels
with plausible synthetic anatomy (rather than blanking, which breaks some processing tools). The
shared volumes are part-real, part-synthetic. **Marking need:** declare partial synthesis with
purpose ("privacy protection"), so researchers know facial regions are not measurement data.

### 10. AI super-resolution before publication or tumor-board review
A 3 mm-slice acquisition is upsampled to 1 mm by a super-resolution model for a tumor board
presentation and a journal figure. Fine detail in the shown image is inferred, not measured.
**Marking need:** the exported derivative (secondary capture, PNG for the paper) must carry the
marking even though the source DICOM had none of it — marking must propagate through export
pipelines and format changes.

## C. Malicious manipulation and deep fakes (Art. 50(4) and the threat model)

### 11. Tumor injection/removal attack on a PACS
The published CT-GAN attack (Mirsky et al., 2019) showed an intruder on a hospital network can
inject or remove lung tumors in CT scans well enough to fool radiologists. This is the deep-fake
scenario for imaging: here provenance marking is not a compliance duty of the attacker (who won't
comply) but the *defense* — unmarked/unsigned studies become detectable anomalies. **Marking
need:** verification must fail loudly when pixels change after signing (already covered by the
binding hash) and the ecosystem needs signing at acquisition time to make "no valid manifest"
suspicious.

### 12. AI-altered radiographs for insurance or disability fraud
A claimant uses a consumer generative editor to add a fracture line to a real wrist X-ray
submitted to an insurer. Under Art. 50, the editing tool should have marked the output as
manipulated; the insurer's intake pipeline should check for such marks and for broken provenance.
**Marking need:** a verifier API/CLI that a non-medical relying party (insurer, court) can run,
with clear "manipulated content declared" vs "provenance broken" vs "no provenance" outcomes.

### 13. Retouched figures in a research publication
An author "cleans up" a Western-blot-style problem in imaging: generatively removing an artifact
from a figure in a submitted manuscript. Journals increasingly screen for image manipulation.
**Marking need:** an edit-history (ingredient chain) that a journal can inspect: original
acquisition → each processing step → submitted figure, with any generative step labeled.

## D. Lifecycle and organizational scenarios

### 14. AI segmentation and CAD results stored as DICOM objects
An AI tool produces organ segmentations (DICOM SEG), saliency overlays, or secondary-capture
images with burned-in AI annotations, stored next to the originals in the study. These objects are
entirely AI-generated content that *looks* clinical. **Marking need:** sign derived objects with
their own manifests whose ingredients point to the source series — AI output must never be
confusable with acquired data even after the original tool is gone.

### 15. Mixed real/synthetic dataset release for an EU-funded research consortium
A consortium releases a public dataset: 70% real (defaced) scans, 30% synthetic scans balancing
demographics. Art. 50 marking plus Art. 53-style transparency mean every file must be
machine-classifiable as real vs synthetic, and the dataset card must be able to *prove* the split
rather than assert it. **Marking need:** per-file signed classification plus dataset-level
aggregation — count-of-synthetic verifiable from manifests alone.

---

## Cross-cutting requirements distilled (input for the design session)

1. **Three-way classification per action, not a boolean:** fully generated
   (`trainedAlgorithmicMedia`) / AI-manipulated (`compositeWithTrainedAlgorithmicMedia`) /
   assistive-exempt processing — scenarios 1–3 live or die on this distinction.
2. **Per-action `digitalSourceType`** on `c2pa.actions` entries (C2PA-standard vocabulary,
   IPTC NewsCodes), so generic C2PA validators understand the marking (scenarios 6–8).
3. **Region/scope declaration** for partial synthesis: slices, regions, or "facial voxels"
   (scenarios 4, 9).
4. **Ingredient chains** so measured vs corrected/derived versions are cryptographically linked
   (scenarios 5, 13, 14).
5. **Marking survival across transcode and format conversion** (DICOM→NIfTI→PNG) — the binding
   hash over decoded pixels already helps; the classification must ride with it (scenarios 7, 10).
6. **Robustness beyond sidecars** (Recital 133): sidecars don't survive PACS transfer; embedded
   or re-attachable marking needed (scenarios 6, 11).
7. **Relying-party verification UX:** insurers, journals, dataset consumers need clear outcomes:
   *declared synthetic* / *provenance intact* / *provenance broken* / *no provenance*
   (scenarios 11–13, 15).
8. **Model identity in the record:** software agent, version, and ideally model hash per AI action
   (all scenarios; also serves Art. 12 traceability).
