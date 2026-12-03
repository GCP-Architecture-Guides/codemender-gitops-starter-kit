# Copyright 2023 Google LLC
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
#
# This code is for PoC environment only.
# This demo code is not built for production workload.

"""Tests for Phase 1 & 2 monorepo profiling, GCS cache hooks, sparse checkout, and deploy sizing."""

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import yaml

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(BACKEND_DIR)
sys.path.insert(0, BACKEND_DIR)

import cm_tools  # noqa: E402
import gcs_helpers  # noqa: E402
from git_manager import GitWorkspace  # noqa: E402
import monorepo_profile  # noqa: E402


class MonorepoConfigSchemaTest(unittest.TestCase):
    def test_config_and_command_policy_yaml_schemas(self):
        cfg = yaml.safe_load(monorepo_profile.render_cm_config_yaml("gemini-4-hydrogen"))
        self.assertEqual(cfg["model"], "gemini-4-hydrogen")
        self.assertIn(".tf", cfg["scan"]["extensions"]["include"])
        self.assertIn(".test.ts", cfg["scan"]["extensions"]["exclude"])
        self.assertNotIn("samples", cfg["scan"]["exclude_dirs"])
        self.assertNotIn("sample", cfg["scan"]["exclude_dirs"])
        self.assertIs(cfg["output"]["plain"], True)
        self.assertIn(cfg["execution"]["stall_detection"], (True, "on"))
        self.assertIs(cfg["security"]["trust_repo_instructions"], False)

        policy = yaml.safe_load(monorepo_profile.render_command_policy_yaml())
        self.assertIn("block_patterns", policy)
        self.assertTrue(any("npm install" in p for p in policy["block_patterns"]))


class MonorepoProfilerAndCacheTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.profiles = self.root / "profiles"
        self.repo.mkdir()
        (self.repo / "package.json").write_text(json.dumps({"name": "mono", "version": "1.0.0"}))
        (self.repo / "src").mkdir()
        (self.repo / "src" / "app.ts").write_text("export const x: number = 1;\n")
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "-A"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=self.repo, check=True)

    def test_profile_workspace_stays_outside_repo_and_uploads_on_miss(self):
        uploads = []

        def fake_upload(repo_name, profile_hash, archive_path):
            uploads.append((repo_name, profile_hash, os.path.basename(archive_path)))
            return True

        with mock.patch.dict(os.environ, {"MOCK_MODE": "false"}), \
                mock.patch.object(gcs_helpers, "download_repo_profile", return_value=False), \
                mock.patch.object(gcs_helpers, "upload_repo_profile", side_effect=fake_upload):
            info = monorepo_profile.profile_workspace(
                str(self.repo), repo_name="org/mono", profile_root=str(self.profiles)
            )

        self.assertFalse(info["cache_hit"])
        self.assertIn("typescript", info["languages"])
        self.assertTrue(info["loader_path"] and os.path.isfile(info["loader_path"]))
        loader_txt = Path(info["loader_path"]).read_text(encoding="utf-8")
        self.assertIn("module.registerHooks", loader_txt)
        self.assertIn("stripTypeScriptTypes", loader_txt)
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0][:2], ("org/mono", info["profile_hash"]))

        git_status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=self.repo, capture_output=True, text=True, check=True
        ).stdout.strip()
        self.assertEqual(git_status, "")

        # Verify persisted context lookup feeds cm_verify_context_args & cm_profile_context_args.
        loaded = monorepo_profile.load_workspace_profile_context(str(self.repo), profile_root=str(self.profiles))
        self.assertIn("node24-ts-loader.mjs", loaded)
        with mock.patch.object(cm_tools, "_load_session_profile_context", return_value=loaded):
            verify_args = cm_tools.cm_verify_context_args("sess1")
            fix_args = cm_tools.cm_profile_context_args("sess1")
            self.assertIn("node24-ts-loader.mjs", verify_args[1])
            self.assertIn("node24-ts-loader.mjs", fix_args[1])

    def test_profile_workspace_hydrates_from_gcs_cache_hit(self):
        cached_src = self.root / "cached_src"
        cached_src.mkdir()
        (cached_src / "profile.json").write_text(
            json.dumps({"languages": ["typescript"], "loader_path": str(cached_src / "node24-ts-loader.mjs")})
        )
        (cached_src / "context.txt").write_text("Cached neutral context from GCS\n")
        (cached_src / "node24-ts-loader.mjs").write_text(monorepo_profile.NODE24_TS_LOADER_SOURCE)
        bundle = self.root / "bundle.tar.gz"
        with tarfile.open(bundle, "w:gz") as tf:
            for item in cached_src.iterdir():
                tf.add(item, arcname=item.name)

        def fake_download(_repo, _h, dest_path):
            if dest_path.endswith(".tar.gz"):
                shutil.copyfile(bundle, dest_path)
                return True
            return False

        with mock.patch.dict(os.environ, {"MOCK_MODE": "false"}), \
                mock.patch.object(gcs_helpers, "download_repo_profile", side_effect=fake_download), \
                mock.patch.object(gcs_helpers, "upload_repo_profile") as upload_mock:
            info = monorepo_profile.profile_workspace(
                str(self.repo), repo_name="org/mono", profile_root=str(self.profiles)
            )
        self.assertTrue(info["cache_hit"])
        self.assertEqual(info["context_summary"], "Cached neutral context from GCS")
        upload_mock.assert_not_called()


class SparseCheckoutAndDeploySizingTest(unittest.TestCase):
    def test_compute_sparse_paths_finds_package_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            pkg = ws / "packages" / "auth" / "src" / "routes"
            pkg.mkdir(parents=True)
            (ws / "packages" / "auth" / "package.json").write_text("{}")
            dirs = monorepo_profile.compute_sparse_paths(
                str(ws), ["packages/auth/src/routes/login.ts", "README.md"]
            )
            self.assertEqual(dirs, ["packages/auth", "packages/auth/src/routes"])

    def test_apply_sparse_checkout_and_https_clone_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "repo"
            ws_dir.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=ws_dir, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=ws_dir, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=ws_dir, check=True)
            (ws_dir / "keep" / "sub").mkdir(parents=True)
            (ws_dir / "keep" / "sub" / "a.py").write_text("print(1)\n")
            (ws_dir / "other").mkdir()
            (ws_dir / "other" / "b.py").write_text("print(2)\n")
            subprocess.run(["git", "add", "-A"], cwd=ws_dir, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws_dir, check=True)

            gw = GitWorkspace("sparse-test", repo="org/repo")
            gw.workspace_path = ws_dir
            applied = asyncio.run(gw.apply_sparse_checkout(["keep"]))
            self.assertTrue(applied)
            self.assertTrue((ws_dir / "keep" / "sub" / "a.py").is_file())
            self.assertFalse((ws_dir / "other" / "b.py").exists())

            recorded = []

            async def fake_run(cmd, cwd=None):
                recorded.append(list(cmd))
                return "", ""

            gw._run_command = fake_run
            asyncio.run(gw.clone_repo("tok", "main"))
            self.assertIn("--filter=blob:none", recorded[0])
            self.assertIn("--no-tags", recorded[0])

    def test_deploy_sh_sizing_defaults_and_invalid_sizing_rejected(self):
        deploy_sh = os.path.join(REPO_ROOT, "deploy.sh")
        text = Path(deploy_sh).read_text(encoding="utf-8")
        self.assertIn('MODEL="gemini-4-hydrogen"', text)
        self.assertIn('SIZING="monorepo"', text)
        self.assertIn('DISABLE_CM_SANDBOX="true"', text)
        self.assertIn("CM_STALL_DETECTION=on", text)
        self.assertIn('BACKEND_CPU="8"', text)
        self.assertIn('BACKEND_MEMORY="32Gi"', text)

        res = subprocess.run(
            ["bash", deploy_sh, "-p", "p", "-r", "us-central1", "-g", "o/r", "--sizing", "invalid"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("Unknown --sizing", res.stderr)


if __name__ == "__main__":
    unittest.main()
