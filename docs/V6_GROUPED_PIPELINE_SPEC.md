# PhishGuard V6 grouped-pipeline implementation specification

Status: **IMPLEMENTED — development training has not yet been run.**

## Input contract
- Read the approved PhiUSIIL manifest and exact audited archive only after manual dataset approval is recorded.
- Read only original `URL` and `label` columns.
- Map UCI labels explicitly: `1 -> benign (0)`, `0 -> phishing (1)`.
- Preserve raw URL, normalized URL, private-suffix-aware registrable-domain group, target, and source provenance.
- Never fetch, resolve, render, or visit submitted URLs.
- Never use page title, HTML, DNS, WHOIS, reputation, or other non-URL-derived fields.
- Keep raw corpora and URL rows out of Git history and CI logs.

## Deterministic cleaning
1. Verify archive and CSV SHA-256 against the reviewed manifest.
2. Validate required columns and allowed labels.
3. Normalize with a pinned offline parser and pinned Public Suffix List snapshot, including private suffixes.
4. Reject malformed, non-HTTP(S), credential-bearing, or out-of-policy URLs.
5. Remove every normalized URL with conflicting labels.
6. Deduplicate normalized URLs deterministically and retain provenance.
7. Assert both classes and unique-domain counts are non-zero.
8. Re-run overlap exclusion against pinned V5 development URL/domain inventories before splitting.

## Domain-disjoint split contract
Use private-suffix-aware registrable domains as indivisible groups. A domain must occur in exactly one partition.
- Train: approximately 70%.
- Calibration: approximately 10%.
- Validation: approximately 10%.
- Final internal test: approximately 10%.

These are target proportions, not guarantees. Use deterministic group-aware stratification. If four-way splitting cannot preserve both classes in every partition, fail closed; never fall back to random row splitting.

Before fitting, assert:
- Pairwise domain-set intersections across all partitions are empty.
- Pairwise normalized-URL intersections are empty.
- Both labels exist in each partition.
- Every row has a non-empty source and group key.
- Row, class, and group counts are written to a machine-readable split report.

## Feature/model experiment boundary
Implemented in `train_model_v6.py` with versioned URL-only features and regression tests. Compare predeclared candidates:
1. Character n-gram text baseline.
2. Host/path/query component-aware text representation.
3. Hybrid text plus URL-intrinsic structured features.

Do not let URL length, query presence, or percent encoding alone become decisive. Add regression tests for mixed case, Unicode/IDNA, IPv4/IPv6, user-info, unusual ports, repeated separators, empty query values, malformed escapes, and very long inputs.

Declare model candidates, hyperparameters, features, and comparison criteria before inspecting validation outcomes. Never use sealed V5 evaluation URLs, labels, scores, or errors for development decisions.

## Calibration, threshold, and reporting
- Fit estimators on train only.
- Fit probability calibration on calibration only.
- Select candidate and operating threshold on validation only.
- Keep final internal test untouched until candidate and threshold are frozen.
- Report confusion matrix, FPR, phishing recall, precision, ROC-AUC, PR-AUC, MCC, class counts, and confidence intervals where practical.
- Report pooled and per-source metrics. For a single-source PhiUSIIL experiment, identify the source and do not imply cross-source generalization.
- If no validation threshold meets FPR <= 1% while achieving useful recall, mark the candidate infeasible. Never relax limits to force a pass.

## Artifact and production safety
Every training artifact defaults to:
- `release_gate.status = "pending"`
- `release_gate.passed = false`
- `automatic_production_enablement = false`

Training and CI success are not release approval. Do not modify the live API, frontend, V5 model, environment flags, or production scanner from this development pipeline. Production ML remains disabled until fresh independent external validation, manual review, and all existing release safeguards pass.
