# PhiUSIIL V6 manual review record

Status: **APPROVED FOR V6 DEVELOPMENT ONLY — NOT FOR PRODUCTION**

This record documents the completed automated audit and provides the human approval checklist. A commit of this document does not approve the dataset.

## Audited candidate
- Dataset: PhiUSIIL Phishing URL (Website), UCI dataset 967.
- Official record: https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset
- Published license: CC BY 4.0; verify the exact archive's license and attribution terms before redistribution.
- Raw URL field: `URL`.
- Label mapping: UCI `1 = legitimate`, `0 = phishing`; internal `0 = benign`, `1 = phishing`.
- Only `URL` and `label` were read. Page/HTML-derived columns were discarded.
- No submitted URL was visited or resolved.

## Verified automated audit
Workflow: https://github.com/abhinavcse-er/Url-based-phishing-detection-system/actions/runs/47795845195
- Workflow conclusion: success.
- Published rows: 235,795; published class counts matched.
- Invalid/non-HTTP rows removed: 18.
- Conflicting normalized-URL rows removed: 86.
- Later normalized duplicates removed: 2,883.
- Cleaned rows before V5-domain exclusion: 232,808.
- Exact normalized URL overlap with V5 development sources: 434.
- Registered-domain overlap with V5 development sources: 19,615. This includes the 434 exact-URL overlap rows; do not add them again.
- Remaining candidate: **213,193** (129,077 benign; 84,116 phishing).
- Archive SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`.
- CSV SHA-256: `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.

The audit compared PhiUSIIL with pinned V5 development sources only. It did not access sealed PhreshPhish or PhishTank evaluation cohorts. Abhinav Kumar recorded approval for V6 development/training only on 2026-12-07. Production enablement was not changed.

## Human review checklist
- [ ] Verify CC BY 4.0 license and attribution for the exact downloaded archive.
- [ ] Verify the UCI record, citation, dataset version, and archive identity.
- [ ] Verify label semantics and internal label inversion.
- [ ] Verify only raw URL and label are eligible inputs; discard webpage-derived fields.
- [ ] Review normalization, invalid-row, conflicting-label, and duplicate policies.
- [ ] Review the 19,615 registered-domain overlap exclusions against V5 development data.
- [ ] Review class balance and domain-grouped split feasibility.
- [ ] Confirm raw dataset rows are not committed to Git.
- [ ] Confirm sealed V5 external cohorts remain untouched and evaluation-only.
- [ ] Confirm approval, if granted, is for V6 development only—not production release.

## Human decision — recorded
- Reviewer: **Abhinav Kumar**
- Review date: **2026-12-07**
- Decision: **APPROVE_FOR_V6_DEVELOPMENT_ONLY**
- Rationale / conditions: Approved for V6 development/training only, based on the completed automated audit. Preserve all URL/domain overlap exclusions, URL-only input restrictions, domain-disjoint splits, and sealed external holdouts. This approval does not approve production inference.

Allowed decisions: `APPROVE_FOR_V6_DEVELOPMENT_ONLY`, `REJECT`, or `REQUEST_MORE_EVIDENCE`.

Even dataset approval does not approve a model or production inference. Fresh independent external evaluation and the existing release gate remain mandatory. Production ML flags must stay OFF.
