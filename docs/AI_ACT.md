Here is a one-page summary focusing specifically on **Data Provenance and Data Governance** under the EU AI Act (Regulation (EU) 2024/1689), based on the official text:

# Data Provenance and Governance under the EU AI Act

The European Union Artificial Intelligence Act introduces rigorous standards for data provenance, governance, and transparency. The rules scale based on the risk level of the AI system, with explicit mandates for High-Risk AI, General-Purpose AI (GPAI), and systems generating synthetic content.

### 1. High-Risk AI Systems (Stringent Governance & Traceability)

For AI systems classified as High-Risk (such as those used in critical infrastructure, medical devices, law enforcement, or employment), data provenance is a mandatory pillar of the system's design and operational life.

* **Mandatory Data Provenance Analysis (Article 10):** Article 10(2)(a) dictates that data governance practices must include an "analysis of the origin of the data (data provenance)." This is not a retroactive check but an active governance requirement to ensure data is suited for its intended purpose and free from systemic bias.
* **Justification of Design and Origin (Article 10):** Providers must explicitly document the design choices they make regarding data. Under Article 10(2)(c), this includes documenting the "provenance of these data," their precise nature, and the methodology used for their collection.
* **Documentation and Pre-Market Compliance (Article 11 & Annex IV):** Before a high-risk system can be placed on the EU market, it must pass conformity assessments. Annex IV outlines that the required technical documentation must detail the provenance of the underlying data flows and the criteria used to select the training datasets.
* **Continuous Traceability via Logging (Article 12):** It is not enough to document data at the creation stage. High-risk systems must feature automatic logging to record events throughout their lifecycle, ensuring the continuous traceability of data inputs and system outputs.

### 2. General-Purpose AI Models (GPAI) & Generative AI (Transparency & Copyright)

For foundational models and generative AI (like LLMs or image generators), the Act's focus on provenance shifts heavily toward copyright protection, public transparency, and the legality of the data sources.

* **Public Disclosure of Training Content (Article 53 & Recital 105):** Providers of General-Purpose AI models must compile and publish a "sufficiently detailed summary of the content used for training the general-purpose AI model." This forces companies to be transparent about the provenance of their massive datasets (e.g., public databases, web scraping) without forcing them to reveal strict trade secrets.
* **Copyright Compliance and Opt-Outs (Article 53 & Recital 106):** Providers must implement a policy to respect EU copyright law. This requires knowing the provenance of the data well enough to identify and respect "opt-outs" declared by rights holders against text and data mining.
* **Extraterritorial Reach:** Recital 106 clarifies that these provenance and copyright transparency rules apply to any GPAI model placed on the EU market, regardless of where the data was sourced or where the model was physically trained.

### 3. Synthetic Content (Mandatory Provenance Marking)

When an AI system is used to generate or manipulate content, the Act imposes rules on the *outgoing* provenance of that data, ensuring users know the asset is artificial.

* **Machine-Readable Watermarking (Article 50):** Providers of AI systems that generate synthetic audio, image, video, or text content must ensure the outputs are marked in a machine-readable format and detectable as artificially generated or manipulated.
* **Robustness:** Recital 133 emphasizes that these marking techniques (like watermarking or cryptographic metadata) must be reliable, interoperable, robust, and technically difficult to remove.

### Summary for Implementers

The AI Act treats data provenance not merely as an IT tracking issue, but as a fundamental legal requirement to ensure safety, mitigate bias, protect copyright, and maintain public trust. Organizations deploying AI in the EU must shift from opaque data pipelines to architectures capable of cryptographically proving the origin, integrity, and manipulation history of their datasets.