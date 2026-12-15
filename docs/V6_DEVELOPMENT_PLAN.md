# PhishGuard V6 development plan

Status: development started; no V6 model has been trained or approved.

## Why V6 exists

V5's internal domain-disjoint metrics did not transfer to the two independent
external cohorts. Its strict external phishing recall was approximately 44.8%
on PhreshPhish and 40.0% on PhishTank, while false-positive rates were
approximately 3.72% and 4.52%. These results fail the release requirements
(FPR <= 1%, phishing recall >= 80%).

V5 error diagnostics suggest that many missed phishing URLs do not have the
obvious structural signals used by the current model. Conversely, benign URLs
with long paths, query strings, and percent-encoding are overrepresented among
false positives. These observations are hypotheses for development work, not
permission to tune on the external holdouts.

## Non-negotiable data boundaries

- PhreshPhish and PhishTank V5 evaluation cohorts are sealed evaluation-only
  holdouts. Do not use their rows, labels, scores, error examples, or threshold
  sweeps for fitting, calibration, feature selection, model selection, or
  threshold selection.
- V6 development sources must be separately documented and pinned by immutable
  revision plus checksum. Record license/terms, label meaning, collection
  period, class counts, URL field, source identity, and known overlap with
  other development sources.
- Remove invalid URLs, conflicting normalized-URL labels, and cross-source
  duplicates. Keep source provenance on every row.
- Partition by private-suffix-aware registrable domain. Training, calibration,
  validation, and final internal test domains must be mutually disjoint.
- Report metrics per source as well as pooled metrics. A pooled score must not
  hide a failing source.
- Any final external evaluation for V6 must use a fresh, independent cohort
  that was not used in V5 or V6 development.

## V6 development hypotheses

1. Compare URL character n-grams, more robust host/path/query token features,
   and a hybrid representation rather than assuming V5's hybrid is best.
2. Inspect host, registrable-domain, path, query-key, and query-value tokens
   separately. Preserve useful context without treating URL length, query
   presence, or percent-encoding alone as strong malicious evidence.
3. Add tests for URL parsing edge cases: mixed case, Unicode/IDNA, IPv4/IPv6,
   user-info, unusual ports, repeated separators, empty query values, malformed
   escapes, and very long inputs.
4. Compare calibrated linear models with a structured-feature tree baseline.
   Keep calibration data separate from fitting data.
5. Select the operating threshold only on the V6 development validation split.
   Enforce both a pooled FPR ceiling and per-source FPR ceilings. If no
   threshold satisfies the constraints while producing useful recall, mark
   the candidate infeasible rather than relaxing the limits.

## Release gate (unchanged)

A model is not production-ready unless a fresh external evaluation demonstrates
FPR <= 1% and phishing recall >= 80%, with adequate class counts, documented
provenance, domain-overlap checks, and manual review of false positives and
false negatives. Keep all production ML switches OFF and keep the heuristic
scanner active until all approvals are explicitly completed.

Required runtime safeguards remain:
- ENABLE_ML_INFERENCE=true
- ML_EXTERNAL_VALIDATION_APPROVED=true
- model artifact release_gate.status=approved and release_gate.passed=true

A V6 training run must write a pending/failed release gate by default. Training
or CI success must never approve or enable production inference.

## First implementation milestones

- [x] Create an isolated V6 development branch from the merged V5 branch.
- [x] Record the V6 experiment protocol and data boundaries.
- [x] Screen candidate development-only corpora and document provenance/licensing risks.\n- [x] Obtain and audit a candidate development-only corpus with checksums (PhiUSIIL audit workflow succeeded; human approval remains pending).
- [x] Record human approval for PhiUSIIL development/training only in `docs/V6_PHIUSIIL_MANUAL_REVIEW.md`.
- [x] Implement versioned URL-only V6 feature schema, candidate baselines, and edge-case tests.
- [x] Implement V6 grouped training, calibration, validation threshold selection,
      and source-wise reporting in `train_model_v6.py` (single source: PhiUSIIL).
- [ ] Run development-only experiments and inspect errors without opening the
      sealed V5 external holdouts.
- [ ] Arrange a fresh independent external cohort and review its provenance
      before one-time final evaluation.

## Current state

The PhiUSIIL audit and development-only human approval are recorded. The V6 URL-only
training pipeline and regression tests are implemented; no V6 model training has been
run yet. Production flags, live API, frontend, V5 model, and production scanner remain
unchanged.
