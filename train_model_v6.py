"""PhishGuard V6 URL-only development trainer.

Uses the manually approved PhiUSIIL candidate, rechecks immutable archive/CSV
hashes and V5 development overlap, then trains grouped development experiments.
Never opens submitted URLs or accesses sealed V5 external holdouts.
Artifacts are development-only and always carry a pending release gate.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import zipfile
from io import BytesIO
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import parse_qsl, urlsplit

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from train_model_v4 import calibration_summary, classification_metrics
from train_model_v5 import (
    SOURCES,
    RANDOM_STATE,
    download_source,
    normalized_http_url,
    positive_class_probabilities,
    select_multisource_threshold,
)

DATASET_URL = (
    "https://archive.ics.uci.edu/static/public/967/"
    "phiusiil%2Bphishing%2Burl%2Bdataset.zip"
)
EXPECTED_ARCHIVE_SHA256 = "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a"
EXPECTED_CSV_SHA256 = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"
EXPECTED_ROWS = 235795
CACHE_DIR = Path(".cache/v6-training")
MODEL_DIR = Path("models/v6")
MODEL_PATH = MODEL_DIR / "phiusiil_v6_development.joblib"
METRICS_PATH = MODEL_DIR / "phiusiil_v6_metrics.json"
MAX_FPR = 0.01
MAX_SOURCE_FPR = 0.01


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_bytes(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "PhishGuard-V6-Development/1.0"})
    with urlopen(request, timeout=240) as response:
        return response.read()


def verify_manual_approval() -> None:
    record = Path("docs/V6_PHIUSIIL_MANUAL_REVIEW.md").read_text(encoding="utf-8")
    required = (
        "Reviewer: **Abhinav Kumar**",
        "Decision: **APPROVE_FOR_V6_DEVELOPMENT_ONLY**",
        "This approval does not approve production inference.",
    )
    if not all(marker in record for marker in required):
        raise RuntimeError("PhiUSIIL manual development approval is missing or incomplete.")


def load_approved_phiusiil() -> tuple[pd.DataFrame, dict]:
    verify_manual_approval()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    archive = fetch_bytes(DATASET_URL)
    actual_archive_hash = sha256(archive)
    if actual_archive_hash != EXPECTED_ARCHIVE_SHA256:
        raise RuntimeError("PhiUSIIL archive SHA-256 mismatch; refusing training.")

    with zipfile.ZipFile(BytesIO(archive)) as zf:
        csv_names = [
            name for name in zf.namelist()
            if name.lower().endswith(".csv")
            and "phiusiil_phishing_url_dataset" in name.lower()
        ]
        if len(csv_names) != 1:
            raise RuntimeError(f"Expected one PhiUSIIL CSV, found {len(csv_names)}.")
        csv_bytes = zf.read(csv_names[0])

    actual_csv_hash = sha256(csv_bytes)
    if actual_csv_hash != EXPECTED_CSV_SHA256:
        raise RuntimeError("PhiUSIIL CSV SHA-256 mismatch; refusing training.")

    # Explicitly read only the original URL and label columns.
    frame = pd.read_csv(BytesIO(csv_bytes), usecols=["URL", "label"], dtype=str)
    if len(frame) != EXPECTED_ROWS:
        raise RuntimeError(f"Expected {EXPECTED_ROWS} rows; got {len(frame)}.")
    labels = frame["label"].astype(str).str.strip()
    if not labels.isin({"0", "1"}).all():
        raise RuntimeError("Unexpected PhiUSIIL label value.")
    frame["target"] = (labels == "0").astype(int)  # UCI 0=phishing, 1=legitimate.
    parsed = frame["URL"].map(normalized_http_url)
    valid_mask = parsed.notna() & frame["URL"].astype(str).str.len().between(4, 2048)
    frame = frame.loc[valid_mask].copy()
    parsed = parsed.loc[valid_mask]
    frame["normalized_url"] = parsed.map(lambda item: item[0])
    frame["url"] = parsed.map(lambda item: item[1])
    frame["site"] = parsed.map(lambda item: item[2])

    conflict_labels = frame.groupby("normalized_url")["target"].nunique()
    conflicts = set(conflict_labels[conflict_labels > 1].index)
    frame = frame.loc[~frame["normalized_url"].isin(conflicts)].copy()
    frame = frame.drop_duplicates("normalized_url", keep="first").reset_index(drop=True)

    diagnostics = {
        "archive_sha256": actual_archive_hash,
        "csv_sha256": actual_csv_hash,
        "rows_after_source_cleaning_before_v5_overlap": int(len(frame)),
        "source_class_counts_before_v5_overlap": {
            "benign": int((frame.target == 0).sum()),
            "phishing": int((frame.target == 1).sum()),
        },
    }
    return frame[["url", "normalized_url", "site", "target"]], diagnostics


def exclude_v5_development_overlap(frame: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    dev_urls: set[str] = set()
    dev_sites: set[str] = set()
    cache = CACHE_DIR / "v5_sources"
    for source in SOURCES:
        path = download_source(source, cache)
        source_frame = pd.read_csv(
            path, usecols=["url", "phishing"], dtype=str, keep_default_na=False
        )
        parsed = source_frame["url"].map(normalized_http_url)
        valid = parsed.notna()
        dev_urls.update(parsed.loc[valid].map(lambda item: item[0]).tolist())
        dev_sites.update(parsed.loc[valid].map(lambda item: item[2]).tolist())

    url_overlap = frame.normalized_url.isin(dev_urls)
    domain_overlap = frame.site.isin(dev_sites)
    # Domain overlap includes exact URL overlap; remove the union once.
    remove = url_overlap | domain_overlap
    kept = frame.loc[~remove].reset_index(drop=True)
    report = {
        "v5_dev_unique_urls": len(dev_urls),
        "v5_dev_unique_domains": len(dev_sites),
        "exact_url_overlap_rows": int(url_overlap.sum()),
        "registered_domain_overlap_rows": int(domain_overlap.sum()),
        "rows_removed_by_overlap_union": int(remove.sum()),
        "rows_after_v5_overlap_exclusion": int(len(kept)),
        "class_counts_after_v5_overlap_exclusion": {
            "benign": int((kept.target == 0).sum()),
            "phishing": int((kept.target == 1).sum()),
        },
    }
    if len(kept) < 1000 or kept.target.nunique() != 2:
        raise RuntimeError("Insufficient rows/classes after strict V5 overlap exclusion.")
    return kept, report


def component_tokens(value: str) -> list[str]:
    """Component-tagged lexical tokens; URL string only, no network access."""
    raw = html.unescape(str(value or "")).strip()
    candidate = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower()
        path = parsed.path.lower()
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=500)
    except (ValueError, TypeError):
        return ["malformed"]
    tokens: list[str] = []
    for label in host.split("."):
        if label:
            tokens.extend("host:" + token for token in re.findall(r"[a-z0-9-]+", label))
    tokens.extend("path:" + token for token in re.findall(r"[a-z0-9]+", path))
    for key, val in query_pairs:
        tokens.extend("qkey:" + token for token in re.findall(r"[a-z0-9]+", key.lower()))
        tokens.extend("qval:" + token for token in re.findall(r"[a-z0-9]+", val.lower()))
    if parsed.scheme:
        tokens.append("scheme:" + parsed.scheme.lower())
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None:
        tokens.append("port:" + str(port))
    return tokens or ["empty"]


def extract_structural_features(urls) -> csr_matrix:
    """Bounded URL-intrinsic features; length and encoding are weak signals only."""
    if isinstance(urls, str):
        urls = [urls]
    rows = []
    for raw in urls:
        value = str(raw or "")
        candidate = value if "://" in value else "https://" + value
        try:
            parsed = urlsplit(candidate)
            host = parsed.hostname or ""
            path = parsed.path or ""
            query = parsed.query or ""
            pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=500)
            port = parsed.port
            scheme = parsed.scheme.lower()
        except (ValueError, TypeError):
            host, path, query, pairs, port, scheme = "", "", "", [], None, ""
        rows.append([
            min(len(value), 2048) / 2048.0,
            min(len(host), 253) / 253.0,
            min(len(path), 1024) / 1024.0,
            min(len(query), 1024) / 1024.0,
            min(len(pairs), 100) / 100.0,
            min(host.count("."), 20) / 20.0,
            min(sum(ch.isdigit() for ch in host), 30) / 30.0,
            min(host.count("-"), 20) / 20.0,
            float(scheme == "https"),
            float(port is not None),
            float("xn--" in host.lower()),
            float(any(ord(ch) > 127 for ch in value)),
            float("@" in value),
            float("%" in value),
            float(path.startswith("//")),
        ])
    return csr_matrix(np.asarray(rows, dtype=np.float32))


def build_v6_candidates() -> dict[str, Pipeline]:
    char = TfidfVectorizer(
        analyzer="char", ngram_range=(3, 5), min_df=2,
        max_features=100000, sublinear_tf=True, dtype=np.float32,
    )
    component = TfidfVectorizer(
        analyzer=component_tokens, min_df=2, max_features=50000,
        sublinear_tf=True, dtype=np.float32,
    )
    structured = Pipeline([
        ("extract", FunctionTransformer(extract_structural_features, validate=False)),
        ("scale", StandardScaler(with_mean=False)),
    ])

    def classifier(features):
        return Pipeline([
            ("features", features),
            ("classifier", LogisticRegression(
                C=1.0, max_iter=1200, solver="liblinear", random_state=RANDOM_STATE
            )),
        ])

    return {
        "character_ngram_baseline": classifier(char),
        "component_aware_url_tokens": classifier(component),
        "hybrid_char_component_structure": classifier(FeatureUnion([
            ("char", char),
            ("components", component),
            ("url_structure", structured),
        ])),
    }


def validate_partitions(frame: pd.DataFrame, splits: dict) -> dict:
    domains, urls, report = {}, {}, {}
    for name, indexes in splits.items():
        part = frame.iloc[indexes]
        if part.target.nunique() != 2:
            raise RuntimeError(f"{name} partition does not contain both classes.")
        if part.site.isna().any() or (part.site.astype(str).str.len() == 0).any():
            raise RuntimeError(f"{name} contains a row without a registered-domain group.")
        domains[name] = set(part.site.astype(str))
        urls[name] = set(part.normalized_url.astype(str))
        report[name] = {
            "rows": int(len(part)),
            "benign": int((part.target == 0).sum()),
            "phishing": int((part.target == 1).sum()),
            "unique_registered_domains": int(part.site.nunique()),
        }
    names = list(splits)
    for i, left in enumerate(names):
        for right in names[i + 1:]:
            if domains[left] & domains[right]:
                raise RuntimeError(f"Domain leakage between {left} and {right}.")
            if urls[left] & urls[right]:
                raise RuntimeError(f"Normalized URL leakage between {left} and {right}.")
    return report


def main() -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    frame, source_report = load_approved_phiusiil()
    frame, overlap_report = exclude_v5_development_overlap(frame)

    from train_model_v5 import make_grouped_splits
    urls = frame.url.reset_index(drop=True)
    targets = frame.target.reset_index(drop=True)
    groups = frame.site.reset_index(drop=True)
    splits = make_grouped_splits(urls, targets, groups)
    split_report = validate_partitions(frame, splits)

    x_train, y_train = urls.iloc[splits["training"]], targets.iloc[splits["training"]]
    x_cal, y_cal = urls.iloc[splits["calibration"]], targets.iloc[splits["calibration"]]
    x_val, y_val = urls.iloc[splits["validation"]], targets.iloc[splits["validation"]]
    x_test, y_test = urls.iloc[splits["test"]], targets.iloc[splits["test"]]
    source_val = np.repeat("PhiUSIIL", len(y_val))

    candidates = {}
    best = None
    for name, estimator in build_v6_candidates().items():
        print("Training V6 candidate:", name)
        estimator.fit(x_train, y_train)
        calibrated = CalibratedClassifierCV(
            estimator=FrozenEstimator(estimator), method="sigmoid"
        )
        calibrated.fit(x_cal, y_cal)
        val_scores = positive_class_probabilities(calibrated, x_val)
        threshold, threshold_report = select_multisource_threshold(
            y_val, val_scores, source_val,
            max_false_positive_rate=MAX_FPR,
            max_source_false_positive_rate=MAX_SOURCE_FPR,
        )
        candidates[name] = {
            "validation": threshold_report,
            "threshold": float(threshold),
            "feasible": bool(threshold_report.get("feasible", False)),
        }
        if threshold_report.get("feasible", False):
            rank = (
                threshold_report["global_metrics"]["mcc"],
                threshold_report["global_metrics"]["recall_phishing"],
                -threshold_report["global_metrics"]["false_positive_rate"],
            )
            if best is None or rank > best["rank"]:
                best = {
                    "rank": rank, "name": name, "model": calibrated,
                    "threshold": threshold, "validation": threshold_report,
                }

    if best is None:
        raise RuntimeError(
            "No candidate met validation FPR constraints with non-zero phishing recall; "
            "no model artifact will be marked usable."
        )

    # Internal test is evaluated only after candidate and threshold are frozen.
    test_scores = positive_class_probabilities(best["model"], x_test)
    test_metrics = classification_metrics(y_test, test_scores, best["threshold"])
    metadata = {
        "model_version": 6,
        "feature_schema_version": 1,
        "dataset": "PhiUSIIL UCI 967",
        "dataset_archive_sha256": source_report["archive_sha256"],
        "dataset_csv_sha256": source_report["csv_sha256"],
        "source_cleaning": source_report,
        "training_source": "PhiUSIIL only; single-source development benchmark",
        "overlap_exclusion": overlap_report,
        "split_report": split_report,
        "selected_candidate": best["name"],
        "candidate_validation_results": candidates,
        "threshold_selection": {
            "partition": "validation",
            "maximum_global_fpr": MAX_FPR,
            "maximum_per_source_fpr": MAX_SOURCE_FPR,
            "selected_threshold": float(best["threshold"]),
            "selected_validation": best["validation"],
            "test_used_for_selection": False,
        },
        "internal_test_metrics": test_metrics,
        "internal_test_per_source_metrics": {
            "PhiUSIIL": {"rows": int(len(y_test)), "metrics": test_metrics}
        },
        "test_calibration_summary": calibration_summary(y_test, test_scores),
        "label_mapping": {"UCI_1": "benign_0", "UCI_0": "phishing_1"},
        "feature_policy": "URL-only; no network, DNS, WHOIS, page or HTML features",
        "sealed_v5_external_holdouts_accessed": False,
        "automatic_production_enablement": False,
        "release_gate": {
            "status": "pending_external_validation",
            "passed": False,
            "reason": "Internal single-source development results are not independent external validation.",
            "required_checks": [
                "Fresh independent external cohort with verified provenance.",
                "No overlap with V5 or V6 development URLs/domains.",
                "FPR <= 1% and phishing recall >= 80% on the independent cohort.",
                "Manual false-positive and false-negative review.",
                "Explicit manual release approval and existing runtime safeguards.",
            ],
        },
    }
    joblib.dump({"model": best["model"], "metadata": metadata}, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(json.dumps({
        "selected_candidate": best["name"],
        "validation": best["validation"],
        "internal_test_metrics": test_metrics,
        "release_gate": metadata["release_gate"],
        "model_path": str(MODEL_PATH),
        "metrics_path": str(METRICS_PATH),
    }, indent=2))


if __name__ == "__main__":
    main()
