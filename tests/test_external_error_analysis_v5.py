import unittest

import numpy as np
import pandas as pd

from analyze_external_errors_v5 import (
    feature_error_rates,
    threshold_sweep,
    url_shape_flags,
)


class V5ExternalErrorAnalysisTests(unittest.TestCase):
    def test_url_shape_flags_cover_common_url_patterns(self):
        flags = url_shape_flags(
            "https://xn--example-9d0b.com/login?id=123%20x"
        )
        self.assertTrue(flags["punycode_host"])
        self.assertTrue(flags["has_query"])
        self.assertTrue(flags["has_non_root_path"])
        self.assertTrue(flags["has_percent_encoding"])

    def test_feature_error_rates_separate_fn_fp_from_correct_predictions(self):
        frame = pd.DataFrame({
            "url": [
                "https://plain.example/",
                "https://xn--bad.example/login?x=1",
                "https://safe.example/",
                "https://123.123.123.123/login",
            ],
            "target": [1, 1, 0, 0],
            "predicted": [0, 1, 0, 1],
        })
        report = feature_error_rates(frame)
        self.assertEqual(report["false_negative_phishing"]["rows"], 1)
        self.assertEqual(report["true_positive_phishing"]["rows"], 1)
        self.assertEqual(report["false_positive_benign"]["rows"], 1)
        self.assertEqual(report["true_negative_benign"]["rows"], 1)

    def test_threshold_sweep_reports_fixed_thresholds_without_selecting_one(self):
        labels = np.array([0, 0, 1, 1])
        scores = np.array([0.1, 0.4, 0.6, 0.9])
        rows = threshold_sweep(labels, scores, thresholds=(0.5, 0.8))
        self.assertEqual([row["threshold"] for row in rows], [0.5, 0.8])
        self.assertEqual(len(rows), 2)


if __name__ == "__main__":
    unittest.main()
