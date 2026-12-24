import os
import unittest
from unittest.mock import patch

from cryptnode_inference.config import Settings


class SettingsTests(unittest.TestCase):
    def test_local_vllm_default_is_valid(self):
        settings = Settings()
        settings.validate()
        self.assertEqual(settings.upstream_base_url, "http://127.0.0.1:8000/v1")

    def test_remote_http_upstream_is_rejected(self):
        settings = Settings(upstream_base_url="http://inference.example/v1")
        with self.assertRaisesRegex(ValueError, "Remote upstream"):
            settings.validate(allow_remote=True)

    def test_remote_https_requires_explicit_opt_in(self):
        settings = Settings(upstream_base_url="https://inference.example/v1")
        with self.assertRaisesRegex(ValueError, "Remote upstream"):
            settings.validate()
        settings.validate(allow_remote=True)

    def test_non_loopback_bind_requires_api_key(self):
        settings = Settings(bind_host="0.0.0.0")
        with self.assertRaisesRegex(ValueError, "CRYPTNODE_API_KEY"):
            settings.validate()

    def test_non_loopback_bind_accepts_api_key(self):
        settings = Settings(bind_host="0.0.0.0", api_key="test-secret")
        settings.validate()

    def test_environment_remote_opt_in(self):
        env = {
            "CRYPTNODE_LLM_BASE_URL": "https://inference.example/v1",
            "CRYPTNODE_LLM_ALLOW_REMOTE": "true",
        }
        with patch.dict(os.environ, env, clear=True):
            settings = Settings.from_env()
        self.assertEqual(settings.upstream_base_url, "https://inference.example/v1")


if __name__ == "__main__":
    unittest.main()
