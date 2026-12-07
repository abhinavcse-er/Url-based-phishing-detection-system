# V6 dataset source inventory and intake decisions

Research snapshot date: 2026-12-07
Branch: ml-model-v6-development
Status: source screening only. No external dataset has been downloaded or added
to training. A source is not approved merely because it is public.

## Existing V5 development and holdout lineage

V5 development sources are pinned in `train_model_v5.py`:
- PhishFusion
- Ebbu2017
- PhishStorm

V5 external holdouts:
- PhishTank
- PhreshPhish

The V5 upstream dataset README describes PhishTank as a separate dataset in
that repository. V6 must preserve all existing V5 development and holdout
boundaries. Any candidate with uncertain lineage is quarantined until audited.

## Candidate source decisions

| Candidate | Published composition / provenance | V6 decision |
|---|---|---|
| LegitPhish (2025) | 101,219 labeled URLs; phishing sourced from URLhaus and PhishTank; benign URLs from Google Search API and curated high-authority sites; CC BY 4.0 | Do not use phishing rows: PhishTank is a V5 holdout and URLhaus is malware-distribution data, not a phishing-only label. Benign-only rows may be considered after URL/domain overlap checks and a field-level audit. |
| CompPhish (2025) | 15,358 URLs plus HTML; phishing from PhishTank and OpenPhish; benign from DataForSEO Top-1000; CC BY 4.0 | Do not use phishing rows: PhishTank overlap and OpenPhish lineage risk. Benign-only rows may be considered after verifying mapping, crawl date, label semantics, and domain overlap. |
| URL-Phish (2025) | 111,660 URLs; phishing from PhishTank (Nov 2024–Sep 2025); benign from ROR and top-ranked domains; CC BY 4.0 | Do not use phishing rows. Benign-only subset may be considered after verifying exact data files and domain/URL overlap. |
| OpenPhish Community Feed | Active phishing URL snapshot, updated every 12 hours; provider terms restrict free feed to personal, academic, or independent research that does not support business operations; no archive | Not approved for this product's model-development pipeline under the free-feed terms. Do not download or ingest. Academic Use Program requires institutional approval, is non-commercial, and does not permit sharing data with third parties. |
| Phishing.Database | Community-maintained threat lists with active/inactive/invalid URL/domain files; project repository has an MIT license file, but feed-level provenance and data reuse terms need separate confirmation | Quarantined. Do not infer that the repository code license automatically licenses all contributed threat data. Need source lineage, feed terms, timestamps, and false-positive handling before considering it. |
| URLhaus | Malware URL feed, explicitly scoped to URLs distributing malware; URLhaus states phishing sites are not in scope | Not a phishing-positive training source. Do not relabel malware URLs as phishing. Could be a separate malware-vs-benign research task, not this binary phishing model. |
| Tranco | Research-oriented ranking of popular domains, assembled from multiple providers with mixed upstream license terms, including CC BY-NC sources | Not approved as a benign-label source by itself. Popularity/ranking does not prove every URL or page is benign; review terms and use only with a defensible sampling/verification process. |

## Recommended next intake sequence

1. Audit the benign-only subsets of LegitPhish, CompPhish, and URL-Phish.
   Their phishing subsets remain excluded due to PhishTank/OpenPhish lineage.
2. For each benign-only candidate, obtain the original data file and record:
   source DOI/version, exact download URL, access date, license, checksum,
   label semantics, original source fields, collection/crawl dates, row count,
   URL count, unique eTLD+1 count, and any known source lineage.
3. Compare normalized URLs and private-suffix-aware registrable domains against
   all V5 development rows and both V5 holdout cohorts. Remove exact duplicates,
   label conflicts, and any holdout-domain overlap. Do not expose holdout labels
   or use their errors for feature or threshold tuning.
4. If independent phishing-positive labels are not available under compatible
   terms, do not fabricate positives from malware feeds or unverified community
   lists. Seek a documented academic research dataset or an approved academic
   feed with permission for this specific project.
5. Pin only the exact files that pass the above audit. Keep raw datasets out of
   Git; store manifests, checksums, source documentation, and reproducible
   download instructions instead.

## Source references

- V5 upstream corpus README:
  https://github.com/aI-area/PhishDetecting/blob/main/dataset/README.md
- LegitPhish paper and data description:
  https://pmc.ncbi.nlm.nih.gov/articles/PMC12538017/
  DOI: https://doi.org/10.1016/j.dib.2025.111972
- CompPhish dataset, version 1:
  https://data.mendeley.com/datasets/fmbs4kp9wz/1
  DOI: https://doi.org/10.17632/fmbs4kp9wz.1
- URL-Phish catalog entry:
  https://datasetcatalog.nlm.nih.gov/dataset?q=0002924388
  Dataset: https://data.mendeley.com/datasets/65z9twcx3r
- OpenPhish Community Feed terms and feed information:
  https://openphish.com/phishing_feeds.html
  https://openphish.com/terms.html
- OpenPhish Academic Use Program:
  https://www.openphish.com/academic_use.html
- Phishing.Database project and license:
  https://github.com/Phishing-Database/Phishing.Database
  https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE
- URLhaus API and explicit scope:
  https://urlhaus.abuse.ch/api/
- Tranco list and provider attribution:
  https://tranco-list.eu/

## Current intake status

- [x] Review V5 source and holdout lineage.
- [x] Screen public dataset candidates and their published label sources.
- [x] Record reuse/licensing cautions and exclusion decisions.
- [ ] Obtain and audit candidate benign-only files.
- [ ] Find an independent, compatible phishing-positive source.
- [ ] Produce a pinned V6 dataset manifest with checksums and overlap report.
- [ ] Train V6 only after the manifest passes review.

No V6 model training has been performed. No production files or runtime flags
have been changed.
