"""Audit PhiUSIIL as a possible V6 URL-only development source.

Downloads the official UCI archive and the pinned V5 development corpora.
Never reads or opens submitted URLs. Never accesses sealed external holdouts.
Writes a machine-readable audit report; it does not train or approve a model.
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen

import pandas as pd

from train_model_v5 import SOURCES, download_source, normalized_http_url

UCI_ZIP_URL = (
    "https://archive.ics.uci.edu/static/public/967/"
    "phiusiil%2Bphishing%2Burl%2Bdataset.zip"
)
EXPECTED_ROWS = 235795
EXPECTED_BENIGN = 134850
EXPECTED_PHISHING = 100945
OUT = Path("v6_phiusiil_dataset_audit.json")
CACHE = Path(".cache/v6-dataset-audit")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "PhishGuard-V6-Dataset-Audit/1.0"})
    with urlopen(request, timeout=180) as response:
        return response.read()


def main() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    archive = fetch(UCI_ZIP_URL)
    archive_path = CACHE / "phiusiil.zip"
    archive_path.write_bytes(archive)

    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        csv_names = [
            name for name in zf.namelist()
            if name.lower().endswith(".csv")
            and "phiusiil_phishing_url_dataset" in name.lower()
        ]
        if len(csv_names) != 1:
            raise RuntimeError(f"Expected exactly one PhiUSIIL CSV, found: {csv_names}")
        csv_bytes = zf.read(csv_names[0])

    raw_path = CACHE / "PhiUSIIL_Phishing_URL_Dataset.csv"
    raw_path.write_bytes(csv_bytes)
    frame = pd.read_csv(io.BytesIO(csv_bytes), usecols=["URL", "label"], dtype=str)
    if len(frame) != EXPECTED_ROWS:
        raise RuntimeError(f"Expected {EXPECTED_ROWS} rows, received {len(frame)}")
    labels = frame["label"].astype(str).str.strip()
    if not labels.isin({"0", "1"}).all():
        raise ValueError(f"Unexpected label values: {sorted(set(labels))}")
    # UCI mapping: 1=legitimate, 0=phishing. Internal convention: 1=phishing.
    frame["target"] = (labels == "0").astype(int)
    parsed = frame["URL"].map(normalized_http_url)
    valid_mask = parsed.notna() & frame["URL"].astype(str).str.len().between(4, 2048)
    valid = frame.loc[valid_mask].copy()
    parsed_valid = parsed.loc[valid_mask]
    valid["normalized_url"] = parsed_valid.map(lambda item: item[0])
    valid["site"] = parsed_valid.map(lambda item: item[2])

    conflict_sizes = valid.groupby("normalized_url")["target"].nunique()
    conflict_keys = set(conflict_sizes[conflict_sizes > 1].index)
    conflict_rows = int(valid["normalized_url"].isin(conflict_keys).sum())
    no_conflicts = valid.loc[~valid["normalized_url"].isin(conflict_keys)].copy()
    duplicate_rows = int(no_conflicts.duplicated("normalized_url", keep="first").sum())
    cleaned = no_conflicts.drop_duplicates("normalized_url", keep="first")

    dev_urls: set[str] = set()
    dev_sites: set[str] = set()
    dev_counts = {}
    for source in SOURCES:
        source_path = download_source(source, CACHE / "v5_sources")
        source_df = pd.read_csv(
            source_path, usecols=["url", "phishing"], dtype=str, keep_default_na=False
        )
        source_parsed = source_df["url"].map(normalized_http_url)
        source_valid = source_parsed.notna()
        source_urls = source_parsed.loc[source_valid].map(lambda item: item[0])
        source_sites = source_parsed.loc[source_valid].map(lambda item: item[2])
        dev_urls.update(source_urls.tolist())
        dev_sites.update(source_sites.tolist())
        dev_counts[source["name"]] = {
            "rows": int(len(source_df)),
            "valid_urls": int(source_valid.sum()),
            "unique_normalized_urls": int(source_urls.nunique()),
            "unique_registered_domains": int(source_sites.nunique()),
            "git_blob_sha1": source["git_blob_sha1"],
        }

    url_overlap_mask = cleaned["normalized_url"].isin(dev_urls)
    domain_overlap_mask = cleaned["site"].isin(dev_sites)
    strict_candidate = cleaned.loc[~url_overlap_mask & ~domain_overlap_mask]

    report = {
        "report_type": "phishguard_v6_phiusiil_pretraining_audit",
        "dataset": "PhiUSIIL Phishing URL (Website), UCI dataset 967",
        "official_archive_url": UCI_ZIP_URL,
        "archive_sha256": sha256(archive),
        "csv_filename": csv_names[0],
        "csv_sha256": sha256(csv_bytes),
        "raw_rows": int(len(frame)),
        "expected_published_rows": EXPECTED_ROWS,
        "published_label_counts": {
            "legitimate_label_1": int((labels == "1").sum()),
            "phishing_label_0": int((labels == "0").sum()),
        },
        "published_expected_counts_match": (
            int((labels == "1").sum()) == EXPECTED_BENIGN
            and int((labels == "0").sum()) == EXPECTED_PHISHING
        ),
        "required_columns_present": all(c in frame.columns for c in ("URL", "label")),
        "invalid_or_non_http_rows_removed": int((~valid_mask).sum()),
        "conflicting_normalized_url_rows_removed": conflict_rows,
        "later_normalized_duplicate_rows_removed": duplicate_rows,
        "rows_after_cleaning": int(len(cleaned)),
        "class_counts_after_cleaning": {
            "benign": int((cleaned["target"] == 0).sum()),
            "phishing": int((cleaned["target"] == 1).sum()),
        },
        "unique_registered_domains_after_cleaning": int(cleaned["site"].nunique()),
        "v5_development_sources": dev_counts,
        "v5_development_unique_normalized_urls": len(dev_urls),
        "v5_development_unique_registered_domains": len(dev_sites),
        "v5_exact_normalized_url_overlap_rows": int(url_overlap_mask.sum()),
        "v5_registered_domain_overlap_rows": int(domain_overlap_mask.sum()),
        "rows_after_excluding_all_v5_url_and_domain_overlap": int(len(strict_candidate)),
        "class_counts_after_v5_overlap_exclusion": {
            "benign": int((strict_candidate["target"] == 0).sum()),
            "phishing": int((strict_candidate["target"] == 1).sum()),
        },
        "training_approval": "PENDING_MANUAL_REVIEW",
        "model_training_performed": False,
        "sealed_v5_external_holdouts_accessed": False,
        "production_enablement_changed": False,
        "notes": [
            "Only raw URL and label columns were loaded from PhiUSIIL.",
            "UCI label 1=legitimate and 0=phishing was mapped to internal 0=benign and 1=phishing.",
            "All URL normalization and registered-domain extraction is offline; no URL was visited or resolved.",
            "All V5 development-source URL and registered-domain overlaps are excluded from the candidate count.",
            "No PhreshPhish or PhishTank external evaluation data, labels, scores, or errors were accessed.",
            "PhiUSIIL has known URL and webpage-derived columns; all columns except URL and label were discarded.",
            "This audit is not an external validation and does not approve production inference.",
        ],
    }
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
