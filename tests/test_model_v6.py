import unittest

import numpy as np

from train_model_v6 import (
    build_v6_candidates,
    component_tokens,
    extract_structural_features,
)


class V6FeatureTests(unittest.TestCase):
    def test_component_tokens_keep_url_parts_separate(self):
        tokens = component_tokens(
            "https://login.example.com/account/reset?next=%2Fhome&blank="
        )
        self.assertIn("host:login", tokens)
        self.assertIn("path:account", tokens)
        self.assertIn("qkey:next", tokens)
        self.assertIn("qkey:blank", tokens)

    def test_component_tokens_handle_malformed_and_unicode(self):
        self.assertEqual(component_tokens("http://[::1"), ["malformed"])
        tokens = component_tokens("https://xn--bcher-kva.example/路径?q=é")
        self.assertIn("host:xn--bcher-kva", tokens)
        self.assertTrue(any(token.startswith("path:") for token in tokens))

    def test_edge_case_structural_features_are_finite(self):
        urls = [
            "HTTPS://Example.COM:8443/a//b?x=&x=2",
            "https://user:pass@example.com/path",
            "http://127.0.0.1/login",
            "https://[2001:db8::1]/",
            "https://example.com/%ZZ?q=%E0%A4%A",
            "https://example.com/" + ("a" * 5000),
        ]
        matrix = extract_structural_features(urls)
        self.assertEqual(matrix.shape, (len(urls), 15))
        self.assertTrue(np.isfinite(matrix.toarray()).all())

    def test_three_predeclared_candidates_exist(self):
        self.assertEqual(
            set(build_v6_candidates()),
            {
                "character_ngram_baseline",
                "component_aware_url_tokens",
                "hybrid_char_component_structure",
            },
        )


if __name__ == "__main__":
    unittest.main()
