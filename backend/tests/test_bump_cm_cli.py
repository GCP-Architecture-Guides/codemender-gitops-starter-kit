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
"""Unit tests for scripts/bump_cm_cli.py and static checks on bump-cm-cli.yml."""

import importlib.util
import os
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "bump_cm_cli.py"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "bump-cm-cli.yml"

_SPEC = importlib.util.spec_from_file_location("bump_cm_cli", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
bump_cm_cli = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(bump_cm_cli)

SAMPLE_DOCKERFILE = """\
FROM python:3.12-slim
# The download is verified against CM_CLI_SHA256 (sha256 of the 0.25.0 linux-amd64 zip);
# update both values together when bumping the version.
ARG CM_CLI_VERSION=0.25.0
ARG CM_CLI_SHA256=8e4fd10bdf7099d9f16b8ee811f7b8e184f17da331e8ea0bcbcda8c23fa33ad8
"""
NEW_SHA = "3b43b2f74e3f5949379904e59acada53a3fdb6c7de8720bb97c65a7a966d79ff"


class BumpCmCliScriptTest(unittest.TestCase):
    def test_parse_cm_version_and_semver_ordering(self):
        self.assertEqual(bump_cm_cli.parse_cm_version("cm version 0.26.0\n"), "0.26.0")
        self.assertTrue(bump_cm_cli.is_newer_semver("0.26.0", "0.25.0"))
        self.assertTrue(bump_cm_cli.is_newer_semver("0.100.0", "0.26.9"))
        self.assertFalse(bump_cm_cli.is_newer_semver("0.26.0", "0.26.0"))
        self.assertFalse(bump_cm_cli.is_newer_semver("0.25.0", "0.26.0"))
        with self.assertRaises(ValueError):
            bump_cm_cli.parse_cm_version("cm version dev")

    def test_read_and_update_dockerfile_pin(self):
        ver, sha = bump_cm_cli.read_dockerfile_pin(SAMPLE_DOCKERFILE)
        self.assertEqual(ver, "0.25.0")
        self.assertEqual(len(sha), 64)

        updated = bump_cm_cli.update_dockerfile_pin(SAMPLE_DOCKERFILE, "0.26.0", NEW_SHA)
        self.assertEqual(bump_cm_cli.read_dockerfile_pin(updated), ("0.26.0", NEW_SHA))
        self.assertIn("sha256 of the 0.26.0 linux-amd64 zip", updated)
        # Idempotent when re-applied
        self.assertEqual(bump_cm_cli.update_dockerfile_pin(updated, "0.26.0", NEW_SHA), updated)

    def test_rejects_malformed_version_or_sha(self):
        with self.assertRaises(ValueError):
            bump_cm_cli.update_dockerfile_pin(SAMPLE_DOCKERFILE, "stable", NEW_SHA)
        with self.assertRaises(ValueError):
            bump_cm_cli.update_dockerfile_pin(SAMPLE_DOCKERFILE, "0.26.0", "not-a-sha")

    def test_repo_dockerfile_pin_parses_cleanly(self):
        ver, sha = bump_cm_cli.read_dockerfile_pin((REPO_ROOT / "Dockerfile").read_text(encoding="utf-8"))
        self.assertRegex(ver, r"^\d+\.\d+\.\d+$")
        self.assertRegex(sha, r"^[0-9a-f]{64}$")


class BumpCmCliWorkflowSecurityTest(unittest.TestCase):
    def test_workflow_follows_least_privilege_and_pinning(self):
        raw = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertNotIn("X-CodeMender-Auth", raw)
        wf = yaml.safe_load(raw)
        self.assertEqual(wf.get("permissions"), {})
        job = wf["jobs"]["bump-cm-cli"]
        self.assertEqual(job["permissions"], {"contents": "write", "pull-requests": "write"})
        for step in job["steps"]:
            uses = step.get("uses", "")
            if uses:
                self.assertRegex(uses, r"@[0-9a-f]{40}$", f"action must be pinned by full SHA: {uses}")
                if uses.startswith("actions/checkout@"):
                    self.assertIs(step.get("with", {}).get("persist-credentials"), False)
            run = step.get("run", "")
            self.assertNotIn("${{", run, f"avoid inline expression interpolation in run step: {step.get('name')}")


if __name__ == "__main__":
    unittest.main()
