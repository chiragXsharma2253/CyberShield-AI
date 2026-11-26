"""Automated unit tests for CyberShield AI."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from app import app
from services.env_loader import load_env_file


class CyberShieldTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = app.test_client()

    def test_index_loads(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"CyberShield", resp.data)

    def test_health_endpoint_masks_keys(self) -> None:
        with patch.dict(os.environ, {"GEMINI_API_KEY": "AIzaSyTestSecretKey1234"}, clear=False):
            resp = self.client.get("/api/health")
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertTrue(data["ai_ready"])
            self.assertEqual(data["providers"]["gemini"]["masked"], "AIza...1234")
            self.assertNotIn("AIzaSyTestSecretKey1234", resp.get_data(as_text=True))

    def test_chat_validation_and_missing_key(self) -> None:
        resp = self.client.post("/api/chat", json={"message": "   "})
        self.assertEqual(resp.status_code, 400)

        with patch.dict(os.environ, {"GEMINI_API_KEY": "", "GROQ_API_KEY": "", "OPENAI_API_KEY": ""}, clear=False):
            resp2 = self.client.post("/api/chat", json={"message": "What is phishing?"})
            self.assertEqual(resp2.status_code, 400)
            self.assertIn("No AI API key", resp2.get_json()["error"])

    @patch("services.ai_service.requests.post")
    def test_chat_gemini_success(self, mock_post: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "candidates": [{"content": {"parts": [{"text": "Phishing is a social engineering attack."}]}}]
        }
        mock_post.return_value = mock_resp

        with patch.dict(os.environ, {"GEMINI_API_KEY": "AIzaFakeKeyForTest9999"}, clear=False):
            resp = self.client.post("/api/chat", json={"message": "What is phishing?", "provider": "gemini"})
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertEqual(data["provider"], "gemini")
            self.assertIn("Phishing", data["reply"])

    def test_url_scanner_heuristics(self) -> None:
        with patch.dict(os.environ, {"GEMINI_API_KEY": "", "GROQ_API_KEY": "", "OPENAI_API_KEY": ""}, clear=False):
            resp = self.client.post("/api/scan-url", json={"url": "http://192.168.1.50/paypal-login-verify.xyz"})
            self.assertEqual(resp.status_code, 200)
            h = resp.get_json()["heuristics"]
            self.assertEqual(h["risk_level"], "High Risk")
            self.assertGreaterEqual(h["risk_score"], 60)

    def test_email_analyzer(self) -> None:
        with patch.dict(os.environ, {"GEMINI_API_KEY": "", "GROQ_API_KEY": "", "OPENAI_API_KEY": ""}, clear=False):
            resp = self.client.post(
                "/api/analyze-email",
                json={"text": "URGENT! Verify your account immediately or it will be suspended: http://evil.xyz"},
            )
            self.assertEqual(resp.status_code, 200)
            h = resp.get_json()["heuristics"]
            self.assertGreaterEqual(h["risk_score"], 55)

    def test_password_auditor(self) -> None:
        weak = self.client.post("/api/check-password", json={"password": "password123"}).get_json()
        self.assertEqual(weak["strength"], "Weak")

        strong = self.client.post("/api/check-password", json={"password": "Tr0ub4dor&3!CyberShield#99"}).get_json()
        self.assertIn(strong["strength"], ("Strong", "Very Strong"))

    def test_ip_analyzer_validation_and_private_ip(self) -> None:
        bad = self.client.post("/api/analyze-ip", json={"ip": "999.999.999.999"})
        self.assertEqual(bad.status_code, 400)

        priv = self.client.post("/api/analyze-ip", json={"ip": "127.0.0.1"})
        self.assertEqual(priv.status_code, 200)
        self.assertTrue(priv.get_json()["abuseipdb"]["is_private"])

    def test_env_loader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text('TEST_CYBERSHIELD_VAR="hello_world"\n# comment\n', encoding="utf-8")
            os.environ.pop("TEST_CYBERSHIELD_VAR", None)
            load_env_file(env_file)
            self.assertEqual(os.environ.get("TEST_CYBERSHIELD_VAR"), "hello_world")
            os.environ.pop("TEST_CYBERSHIELD_VAR", None)


if __name__ == "__main__":
    unittest.main()
