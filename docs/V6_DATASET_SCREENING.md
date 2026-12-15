# PhishGuard V6 candidate dataset screening

Status: preliminary source screening only. No dataset has been downloaded, approved for fitting, or used for training in this milestone.

## Screening rules

A candidate must have a traceable publisher, explicit label semantics, a usable raw URL field, documented collection/source provenance, redistribution terms, and a stable version or revision. Before use, the raw files must be pinned by immutable URL/revision and SHA-256. We must inspect exact normalized-URL overlap, conflicting labels, registrable-domain overlap with all existing V5 development sources, duplicate rows, invalid URLs, time coverage, and class/source balance.

A paper's reported row count or model score is not evidence that a dataset is independent or suitable. Feature columns computed from page HTML, page title, DNS, WHOIS, or network access are excluded from a URL-only model unless separately justified and available at inference time. Only the original URL string and labels may enter the URL-only V6 pipeline.

## Candidates

### 1. PhiUSIIL Phishing URL (Website) — primary candidate for audit

- Publisher: UCI Machine Learning Repository, dataset 967.
- Citation: Prasad, A. & Chandra, S. (2024), DOI 10.1016/j.cose.2023.103545.
- Published size: 235,795 rows; 134,850 legitimate and 100,945 phishing.
- Label meaning: 1 = legitimate, 0 = phishing.
- URL field: `URL`.
- License: CC BY 4.0 according to UCI.
- Official record: https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset
- Initial assessment: promising because the URL field and label mapping are documented and the repository provides an explicit license. However, 54 features include webpage/source-code-derived attributes. V6 must discard those columns and independently derive URL-only features from the URL string. The record's published description is not enough to establish domain independence from V5 or from any sealed evaluation cohort.
- Decision: **conditional — download and audit only; not yet approved for training**.

### 2. URL-Phish (Mendeley Data V2) — secondary candidate

- Authors: Linh Dam Minh and Hung Tran Cong.
- Version: V2, published 9 March 2026; DOI 10.17632/65z9twcx3r.2.
- Published size: 116,600 unique URLs; 100,000 benign and 16,600 phishing.
- Label meaning: 0 = benign, 1 = phishing.
- URL field: `url`.
- License: CC BY 4.0.
- Official record: https://data.mendeley.com/datasets/65z9twcx3r/2
- Stated provenance: benign samples derived from a ROR/Zenodo source; phishing samples collected from PhishTank between November 2024 and September 2025.
- Initial assessment: raw URL strings are available, but the phishing provenance overlaps a source family already used in V5 external evaluation. Exact URL and domain overlap must be audited; the dataset must not be treated as an independent external holdout. Since it is a derivative compilation, upstream source dates and collection procedures require review.
- Decision: **conditional — audit for possible development-only use only if provenance and overlap are acceptable**.

### 3. LegitPhish — secondary candidate, provenance review required

- Authors: Rachana S. Potpelwar, U.V. Kulkarni, J.M. Waghmare.
- Published dataset size: 101,219 labelled URLs (63,678 phishing; 37,540 legitimate).
- Description: manually verified phishing and legitimate URLs.
- Article/record: https://doi.org/10.1016/j.dib.2025.111972
- Initial assessment: potentially useful because the authors describe manual verification, but the exact downloadable data version, raw URL field, license, source provenance, collection dates, and overlap have not yet been verified from the repository record.
- Decision: **not approved pending metadata and license verification**.

## Excluded from the V6 development pool

- The V5 PhreshPhish and PhishTank evaluation cohorts remain sealed. Their URLs, labels, scores, errors, and threshold sweeps must not be used for V6 fitting, calibration, feature selection, model selection, or threshold selection.
- A mirrored copy, derivative, or re-packaging of a sealed cohort does not become new development data merely because it has a different repository or filename.
- The public PhreshPhish benchmark is not a V6 training source in this project because the existing PhreshPhish cohort is a sealed V5 evaluation source.

## Next audit actions

1. Download candidate files into a temporary CI/local workspace only; do not commit raw URL datasets to Git.
2. Record immutable version/revision, file size, SHA-256, license text, citations, collection dates, label definitions, and URL/label columns.
3. Inspect schema, missingness, malformed URLs, duplicates, conflicting normalized URL labels, and label/source counts.
4. Compare exact normalized URLs and private-suffix-aware registrable domains against V5 development sources. Also run a non-mutating overlap audit against sealed V5 cohorts solely to exclude contamination; do not inspect or use their labels, scores, or errors.
5. If a candidate has substantial or unexplained overlap, reject it or isolate only a demonstrably clean subset using a predeclared rule.
6. Approve the data manifest before implementing training. Preserve source identifiers on every row and report metrics separately by source.

## Safety and release boundary

This document does not approve any candidate dataset for training. No model is trained by this screening step. Production ML remains disabled; the heuristic scanner remains the production path. V6 training must default to a pending/failed release gate and cannot enable inference.
