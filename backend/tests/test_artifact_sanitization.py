# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for verification artifact sanitization before Cloud Storage uploads."""

import asyncio
import base64
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import log_redaction


FAKE_GHP = "ghp_" + ("A" * 36)
FAKE_FINE_PAT = "github_pat_" + ("B" * 32)
FAKE_GCP_KEY = "AIza" + ("C" * 35)
FAKE_RUNTIME_TOKEN = "ghs_" + ("R" * 36)


class _FakeBlob:
    def __init__(self, name, store):
        self.name = name
        self._store = store

    def upload_from_filename(self, path):
        self._store[self.name] = Path(path).read_bytes()

    def upload_from_string(self, data, content_type=None):
        self._store[self.name] = data.encode("utf-8") if isinstance(data, str) else bytes(data)


class _FakeBucket:
    def __init__(self, store):
        self._store = store

    def blob(self, name):
        return _FakeBlob(name, self._store)


class _FakeStorageClient:
    def __init__(self, store):
        self._store = store

    def bucket(self, _name):
        return _FakeBucket(self._store)


class ArtifactSanitizationTests(unittest.TestCase):
    def test_sensitive_artifact_paths(self):
        for blocked in (
            "home/.gitconfig",
            "home/.bashrc",
            "home/.config/gh/hosts.yml",
            "root/.netrc",
            ".ssh/id_rsa",
            ".aws/credentials",
            ".m2/settings.xml",
            ".env",
            ".env.local",
            "tls/server.pem",
            "application_default_credentials.json",
        ):
            with self.subTest(blocked=blocked):
                self.assertTrue(log_redaction.is_sensitive_artifact_path(blocked))

        for allowed in (
            "exploit.sh",
            "REPORT.md",
            "PLAN.md",
            "info.yaml",
            "home/output.txt",
            ".env.example",
        ):
            with self.subTest(allowed=allowed):
                self.assertFalse(log_redaction.is_sensitive_artifact_path(allowed))

    def test_redact_artifact_text_preserves_localhost_poc_headers(self):
        local_basic = base64.b64encode(b"admin:admin").decode("ascii")
        git_basic = base64.b64encode(f"x-access-token:{FAKE_GHP}".encode("utf-8")).decode("ascii")
        sample = (
            f"Authorization: Basic {local_basic}\n"
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"
            f"AUTHORIZATION: basic {git_basic}\n"
            f"url=https://x-access-token:{FAKE_GHP}@github.com/org/repo.git\n"
            f"fine={FAKE_FINE_PAT} gcp={FAKE_GCP_KEY}\n"
        )
        redacted = log_redaction.redact_artifact_text(sample, extra_secrets=[FAKE_RUNTIME_TOKEN])
        self.assertIn(local_basic, redacted)
        self.assertIn("eyJhbGciOiJIUzI1NiJ9.payload.sig", redacted)
        self.assertNotIn(git_basic, redacted)
        self.assertNotIn(FAKE_GHP, redacted)
        self.assertNotIn(FAKE_FINE_PAT, redacted)
        self.assertNotIn(FAKE_GCP_KEY, redacted)

    def test_prepare_verification_artifact_upload_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "home").mkdir()
            gitconfig = root / "home" / ".gitconfig"
            gitconfig.write_text(f'[url "https://x-access-token:{FAKE_GHP}@github.com/"]\n', encoding="utf-8")

            poc = root / "exploit.sh"
            poc.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

            log_file = root / "LOG.md"
            log_file.write_text(f"token={FAKE_GHP} runtime={FAKE_RUNTIME_TOKEN}\n", encoding="utf-8")

            bin_secret = root / "secret.bin"
            bin_secret.write_bytes(b"\x00\x01RAW" + FAKE_GHP.encode("ascii") + b"\x00")

            bin_clean = root / "clean.bin"
            bin_clean.write_bytes(b"\x00\x01\x02CLEAN")

            with mock.patch.dict(os.environ, {"GITHUB_TOKEN": FAKE_RUNTIME_TOKEN}):
                self.assertEqual(
                    log_redaction.prepare_verification_artifact_upload(gitconfig, "home/.gitconfig"),
                    ("skip_sensitive", None),
                )
                self.assertEqual(
                    log_redaction.prepare_verification_artifact_upload(poc, "exploit.sh"),
                    ("upload_file", None),
                )
                action, payload = log_redaction.prepare_verification_artifact_upload(log_file, "LOG.md")
                self.assertEqual(action, "upload_redacted")
                self.assertNotIn(FAKE_GHP, payload)
                self.assertNotIn(FAKE_RUNTIME_TOKEN, payload)
                self.assertEqual(
                    log_redaction.prepare_verification_artifact_upload(bin_secret, "secret.bin"),
                    ("skip_secret", None),
                )
                self.assertEqual(
                    log_redaction.prepare_verification_artifact_upload(bin_clean, "clean.bin"),
                    ("upload_file", None),
                )

    @unittest.skipUnless(importlib.util.find_spec("fastapi") is not None, "fastapi not installed in test env")
    def test_upload_verification_artifacts_end_to_end(self):
        from tests.main_loader import import_real_main

        env_defaults = {
            "GOOGLE_CLOUD_PROJECT": "example-proj",
            "GOOGLE_CLOUD_LOCATION": "us-central1",
            "GOOGLE_GENAI_USE_VERTEXAI": "true",
            "GITHUB_TOKEN": FAKE_RUNTIME_TOKEN,
        }
        uploaded_store = {}
        fake_storage = mock.MagicMock()
        fake_storage.Client.side_effect = lambda: _FakeStorageClient(uploaded_store)

        with tempfile.TemporaryDirectory() as tmp:
            exploit_dir = Path(tmp) / ".exploit"
            (exploit_dir / "home").mkdir(parents=True)
            (exploit_dir / "home" / ".gitconfig").write_text(
                f'[url "https://x-access-token:{FAKE_GHP}@github.com/"]\n',
                encoding="utf-8",
            )
            (exploit_dir / "exploit.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            (exploit_dir / "LOG.md").write_text(
                f"debug token={FAKE_GHP} runtime={FAKE_RUNTIME_TOKEN}\n",
                encoding="utf-8",
            )
            (exploit_dir / "secret.bin").write_bytes(
                b"\x00\x01RAW" + FAKE_GHP.encode("ascii") + b"\x00"
            )

            with mock.patch.dict(os.environ, env_defaults), \
                 mock.patch.dict(sys.modules, {"google.cloud.storage": fake_storage}), \
                 mock.patch("google.cloud.storage", fake_storage, create=True):
                main_mod = import_real_main()
                results = asyncio.run(
                    main_mod.upload_verification_artifacts("deadbeef", tmp, "fid123")
                )

        names = {r["name"] for r in results}
        self.assertIn("exploit.sh", names)
        self.assertIn("LOG.md", names)
        self.assertNotIn("home/.gitconfig", names)
        self.assertNotIn("secret.bin", names)

        log_blob = uploaded_store["sessions/deadbeef/.exploit/fid123/LOG.md"].decode("utf-8")
        self.assertNotIn(FAKE_GHP, log_blob)
        self.assertNotIn(FAKE_RUNTIME_TOKEN, log_blob)
        self.assertIn("[REDACTED", log_blob)


if __name__ == "__main__":
    unittest.main()
