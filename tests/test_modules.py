import unittest
from unittest.mock import MagicMock

from modules import sql_injection, header_analyzer, auth


class TestSqlInjectionDetection(unittest.TestCase):
    def test_detects_mysql_error_signature(self):
        signature = sql_injection._looks_vulnerable(
            "Warning: mysql_fetch_array() expects parameter 1 to be resource"
        )
        self.assertIsNotNone(signature)

    def test_clean_response_has_no_signature(self):
        signature = sql_injection._looks_vulnerable("<html>Welcome back!</html>")
        self.assertIsNone(signature)

    def test_load_default_payloads(self):
        payloads = sql_injection.load_payloads()
        self.assertGreater(len(payloads), 0)
        self.assertIn("' OR 1=1--", payloads)


class TestHeaderAnalyzer(unittest.TestCase):
    def test_flags_all_missing_headers(self):
        fake_response = MagicMock()
        fake_response.headers = {}
        fake_response.url = "http://example.com"

        findings = header_analyzer.analyze(fake_response)
        self.assertEqual(len(findings), len(header_analyzer.EXPECTED_HEADERS))

    def test_no_findings_when_all_headers_present(self):
        fake_response = MagicMock()
        fake_response.headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=63072000",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }
        fake_response.url = "http://example.com"

        findings = header_analyzer.analyze(fake_response)
        self.assertEqual(len(findings), 0)


class TestAuthTokenParsing(unittest.TestCase):
    def test_extracts_single_quoted_token(self):
        html = "<input type='hidden' name='user_token' value='abc123def456'>"
        token = auth._extract_user_token(html)
        self.assertEqual(token, "abc123def456")

    def test_extracts_double_quoted_token(self):
        html = '<input type="hidden" name="user_token" value="fedcba987654">'
        token = auth._extract_user_token(html)
        self.assertEqual(token, "fedcba987654")

    def test_returns_none_when_absent(self):
        token = auth._extract_user_token("<html>no token here</html>")
        self.assertIsNone(token)


if __name__ == "__main__":
    unittest.main()
