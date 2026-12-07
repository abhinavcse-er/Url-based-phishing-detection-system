"""Produce aggregate error diagnostics for a V5 external cohort.

This is an analysis-only tool. It never selects a threshold, changes a model,
or changes release-gate state. External cohorts must remain evaluation-only.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd

from evaluate_external import load_external_dataset, load_phishfusion_source
from train_model_v4 import classification_metrics, positive_class_probabilities
from train_model_v5 import hostname_group


def url_shape_flags(url: str) -> dict[str, bool]:
    """Return coarse, URL-only indicators for aggregate error analysis."""
    value = str(url)
    candidate = value if "://" in value else "https://" + value
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower()
    except ValueError:
        host = ""
    labels = [part for part in host.split(".") if part]
    return {
        "long_url_gt_120": len(value) > 120,
        "long_url_gt_250": len(value) > 250,
        "many_subdomains_ge_3": len(labels) >= 5,
        "host_has_digits": any(char.isdigit() for char in host),
        "host_has_hyphen": "-" in host,
        "punycode_host": "xn--" in host,
        "ip_literal_host": bool(host) and all(
            part.isdigit() and 0 <= int(part) <= 255
            for part in host.split(".")
        ) and len(host.split(".")) == 4,
        "has_query": bool(parsed.query) if host else False,
        "has_non_root_path": bool(parsed.path and parsed.path != "/") if host else False,
        "has_at_symbol": "@" in value,
        "has_percent_encoding": "%" in value,
    }


def feature_error_rates(frame: pd.DataFrame) -> dict:
    """Compare feature prevalence in false negatives/TPs and FPs/TNs."""
    predictions = frame["predicted"].astype(int)
    labels = frame["target"].astype(int)
    groups = {
        "false_negative_phishing": (labels == 1) & (predictions == 0),
        "true_positive_phishing": (labels == 1) & (predictions == 1),
        "false_positive_benign": (labels == 0) & (predictions == 1),
        "true_negative_benign": (labels == 0) & (predictions == 0),
    }
    flags = pd.DataFrame(
        [url_shape_flags(url) for url in frame["url"].astype(str)],
        index=frame.index,
    )
    result = {}
    for group_name, mask in groups.items():
        subset = flags.loc[mask]
        result[group_name] = {
            "rows": int(mask.sum()),
            "feature_prevalence": {
                column: round(float(subset[column].mean()), 6)
                for column in flags.columns
            } if len(subset) else {},
        }
    return result


def threshold_sweep(labels, scores, thresholds=(0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90)):
    """Report fixed operating points; never optimize on the external cohort."""
    rows = []
    for threshold in thresholds:
        rows.append(classification_metrics(labels, scores, float(threshold)))
    return rows


def parse_args():
    parser = argparse.ArgumentParser(
        description="Aggregate V5 error diagnostics; does not tune or approve the model."
    )
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--url-column", default="url")
    parser.add_argument("--label-column", required=True)
    parser.add_argument("--phishing-label", default="1")
    parser.add_argument("--benign-label", default="0")
    parser.add_argument("--source-training-csv", action="append", required=True)
    parser.add_argument("--model", default="models/v5/url_phishing_model.joblib")
    parser.add_argument("--output", default="v5_external_error_analysis.json")
    return parser.parse_args()


def main():
    args = parse_args()
    dataset = Path(args.dataset)
    model_path = Path(args.model)
    source_paths = [Path(item) for item in args.source_training_csv]
    if not dataset.is_file() or not model_path.is_file():
        raise FileNotFoundError("External dataset and V5 model artifact must exist.")
    if any(not path.is_file() for path in source_paths):
        raise FileNotFoundError("Every development source CSV must exist.")

    saved = joblib.load(model_path)
    metadata = saved.get("metadata", {})
    pipeline = saved.get("pipeline")
    if pipeline is None or metadata.get("model_version") != 5:
        raise RuntimeError("Expected a compatible V5 model artifact.")
    development_hashes = set(metadata.get("development_site_hashes", []))
    if not development_hashes:
        raise RuntimeError("V5 artifact is missing its development-domain manifest.")

    frame, cleaning = load_external_dataset(
        dataset, args.url_column, args.label_column,
        args.phishing_label, args.benign_label,
        domain_group_fn=hostname_group,
    )
    source_urls, source_domains = set(), set()
    for path in source_paths:
        urls, domains, _ = load_phishfusion_source(path)
        source_urls.update(urls)
        source_domains.update(domains)

    frame = frame.loc[~frame["normalized_url"].isin(source_urls)].copy()
    frame = frame.loc[~frame["private_site"].isin(source_domains)].copy()
    frame = frame.loc[~frame["site_hash"].isin(development_hashes)].copy()
    if frame.empty or frame["target"].nunique() != 2:
        raise RuntimeError("Strict external cohort is empty or lacks a class.")

    scores = positive_class_probabilities(pipeline, frame["url"].tolist())
    threshold = float(metadata["decision_threshold"])
    frame["score"] = scores
    frame["predicted"] = (scores >= threshold).astype(int)

    # Fixed thresholds are diagnostic only; no external threshold is selected.
    sweep = threshold_sweep(frame["target"].to_numpy(), scores)
    report = {
        "report_type": "phishguard_v5_external_error_analysis",
        "dataset": dataset.name,
        "model_source_commit": metadata.get("source_commit"),
        "selected_model": metadata.get("selected_model"),
        "strict_external_rows": int(len(frame)),
        "strict_external_unique_sites": int(frame["private_site"].nunique()),
        "class_counts": {
            "benign": int((frame["target"] == 0).sum()),
            "phishing": int((frame["target"] == 1).sum()),
        },
        "cleaning": cleaning,
        "operating_threshold_from_development_validation": threshold,
        "operating_point_metrics": classification_metrics(
            frame["target"].to_numpy(), scores, threshold
        ),
        "fixed_threshold_sweep_diagnostic_only": sweep,
        "score_quantiles_by_true_class": {
            "benign": {
                str(q): round(float(frame.loc[frame["target"] == 0, "score"].quantile(q)), 6)
                for q in (0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 0.99, 1.0)
            },
            "phishing": {
                str(q): round(float(frame.loc[frame["target"] == 1, "score"].quantile(q)), 6)
                for q in (0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 0.99, 1.0)
            },
        },
        "url_shape_prevalence_by_error_type": feature_error_rates(frame),
        "safety": {
            "external_data_used_for_training": False,
            "external_data_used_for_calibration": False,
            "external_data_used_for_threshold_selection": False,
            "thresholds_selected_by_this_script": False,
            "production_enablement_changed": False,
            "release_gate_changed": False,
            "interpretation": (
                "Use these aggregates to form hypotheses for a new development dataset. "
                "Do not tune on this cohort or treat this report as release approval."
            ),
        },
    }
    Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
