import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyze_urls import analyze_single_url  # noqa: E402
from phishing_model import is_official, is_phishing, link_facts, normalize, phishing_chance  # noqa: E402


class PhishingModelTests(unittest.TestCase):
    def test_flags_clear_fakes(self):
        for url in ("http://paypa1.com/login", "http://paypal.account-help.top/verify", "http://bank@192.168.1.1:8081/login", "http://appleid-verify.support-center.tk/"):
            self.assertTrue(is_phishing(url), url)

    def test_allows_real_pages(self):
        for url in ("https://www.paypal.com/signin", "https://login.microsoftonline.com/", "https://en.wikipedia.org/wiki/Phishing", "https://docs.python.org/3/library/zlib.html", "https://www.uwindsor.ca/registrar/"):
            self.assertFalse(is_phishing(url), url)

    def test_lookalikes_are_not_official(self):
        for url in ("https://paypal.com.evil.top/signin", "http://paypal.com@evil.top/login", "https://notpaypal.com/signin", "https://sites.google.com/view/x", "https://www.google.com/url?q=http://evil.top"):
            self.assertFalse(is_official(normalize(url)), url)

    def test_scheme_and_www_do_not_change_the_score(self):
        scores = {phishing_chance(prefix + "example-shop.net/sale") for prefix in ("", "http://", "https://", "https://www.")}
        self.assertEqual(len(scores), 1)

    def test_handles_odd_input(self):
        for url in ("http://", "http://[bad", "http://a.b:99999999/x", "ümlaut.example/päth", "x" * 5000):
            result = analyze_single_url(url)
            self.assertTrue(0 <= result.score <= 100, url)
        self.assertEqual(analyze_single_url("").verdict, "Invalid")
        self.assertEqual(len(link_facts("")), 26)

    def test_rules_only_mode_keeps_the_original_score(self):
        self.assertEqual(analyze_single_url("http://bank@192.168.1.1:8081/login", rules_only=True).score, 85)

    def test_saved_result_meets_the_goal(self):
        results = json.loads((ROOT / "model" / "test_results.json").read_text())
        self.assertGreaterEqual(results["all"]["accuracy"], 90)
        self.assertGreater(results["all"]["links"], 50000)


if __name__ == "__main__":
    unittest.main()
