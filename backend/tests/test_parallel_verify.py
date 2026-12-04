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

"""Stdlib-only tests for isolated per-finding git worktrees and parallel PR verification."""

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)


def _ensure_database_stub():
    module = sys.modules.get("database")
    if module is None:
        module = types.ModuleType("database")
        sys.modules["database"] = module
    for name in ("update_scan_status", "log_token_usage", "get_scan_repo_name", "append_scan_step"):
        if not hasattr(module, name):
            setattr(module, name, lambda *args, **kwargs: None)


_ensure_database_stub()
import cm_tools  # noqa: E402
import verify_workspaces  # noqa: E402

HAS_GIT = shutil.which("git") is not None


def _git_env():
    env = dict(os.environ)
    env.update({
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    })
    return env


def _init_repo(repo_dir: Path, files: dict[str, str]) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = _git_env()
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=env, check=True)
    for rel, content in files.items():
        fp = repo_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo_dir, env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, env=env, check=True)


class ParallelVerifyConfigTest(unittest.TestCase):
    def test_max_verify_workers_defaults_and_clamps(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(verify_workspaces.get_max_verify_workers(), 2)
        with mock.patch.dict(os.environ, {"MAX_VERIFY_WORKERS": "0"}):
            self.assertEqual(verify_workspaces.get_max_verify_workers(), 1)
        with mock.patch.dict(os.environ, {"MAX_VERIFY_WORKERS": "99"}):
            self.assertEqual(verify_workspaces.get_max_verify_workers(), 4)
        with mock.patch.dict(os.environ, {"MAX_VERIFY_WORKERS": "not-a-num"}):
            self.assertEqual(verify_workspaces.get_max_verify_workers(), 2)

    def test_cm_verify_forwards_isolated_workspace_and_port_hint(self):
        captured = []

        async def fake_run(cmd, session_id, run_info=None, workspace_path=None, port_base=None):
            captured.append((list(cmd), session_id, workspace_path, port_base))
            return "EXPLOIT SUCCESSFUL"

        with mock.patch.object(cm_tools, "_run_cm_cmd", fake_run), \
                mock.patch.object(cm_tools, "resolve_model", lambda *a, **k: "gemini-4-hydrogen"):
            out = asyncio.run(
                cm_tools.cm_verify("abc123", "f-1", workspace_path="/tmp/wt-f-1", port_base=18040)
            )
        self.assertEqual(out, "EXPLOIT SUCCESSFUL")
        cmd, sid, ws, port = captured[0]
        self.assertEqual(sid, "abc123")
        self.assertEqual(ws, "/tmp/wt-f-1")
        self.assertEqual(port, 18040)
        self.assertIn("--context", cmd)
        ctx = cmd[cmd.index("--context") + 1]
        self.assertIn("18040-18059", ctx)
        self.assertIn("PORT=18040", ctx)

    def test_cm_verify_without_isolation_keeps_two_arg_call_signature(self):
        calls = []

        async def fake_legacy_run(cmd, session_id, run_info=None):
            calls.append(session_id)
            return "ok"

        with mock.patch.object(cm_tools, "_run_cm_cmd", fake_legacy_run), \
                mock.patch.object(cm_tools, "resolve_model", lambda *a, **k: "gemini-4-hydrogen"):
            self.assertEqual(asyncio.run(cm_tools.cm_verify("sess", "f-1")), "ok")
        self.assertEqual(calls, ["sess"])


@unittest.skipUnless(HAS_GIT, "git not installed")
class ParallelVerifyWorktreeTest(unittest.TestCase):
    def test_isolated_cwds_exploit_dirs_distinct_ports_and_bounded_concurrency(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "session-abc123"
            _init_repo(base, {"app.py": "print('hello')\n"})
            (base / ".cm_project").write_text('{"project_id": "p1"}\n', encoding="utf-8")
            (base / ".exploit").mkdir()
            (base / ".exploit" / "stale.txt").write_text("must not leak\n", encoding="utf-8")

            items = [{"id": f"finding/{i}"} for i in range(5)]
            in_flight = 0
            peak = 0
            seen_cwds = []
            seen_ports = []

            async def runner(item, wt_path: str, port_base: int):
                nonlocal in_flight, peak
                in_flight += 1
                peak = max(peak, in_flight)
                try:
                    wt = Path(wt_path)
                    self.assertTrue(wt.is_dir())
                    self.assertTrue((wt / ".cm_project").is_file())
                    self.assertFalse((wt / ".exploit").exists())
                    (wt / ".exploit").mkdir()
                    (wt / ".exploit" / "info.yaml").write_text(f"id: {item['id']}\n", encoding="utf-8")
                    seen_cwds.append(wt_path)
                    seen_ports.append(port_base)
                    await asyncio.sleep(0.03)
                    # Confirm no other shard overwrote our .exploit/info.yaml.
                    self.assertEqual(
                        (wt / ".exploit" / "info.yaml").read_text(encoding="utf-8"),
                        f"id: {item['id']}\n",
                    )
                    return (item["id"], port_base)
                finally:
                    in_flight -= 1

            results = asyncio.run(
                verify_workspaces.run_parallel_verifications(
                    items,
                    str(base),
                    runner,
                    finding_id_fn=lambda it: it["id"],
                    max_workers=2,
                )
            )
            # Preserves input order, distinct paths, distinct 20-port blocks, bounded concurrency.
            self.assertEqual([r[0] for r in results], [f"finding/{i}" for i in range(5)])
            self.assertEqual(len(set(seen_cwds)), 5)
            self.assertEqual(sorted(seen_ports), [18000, 18020, 18040, 18060, 18080])
            self.assertLessEqual(peak, 2)
            # Every worktree was cleaned up.
            for wt_path in seen_cwds:
                self.assertFalse(os.path.exists(wt_path), f"Leaked worktree: {wt_path}")

    def test_cleanup_runs_on_exception_and_cancellation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "session-fail"
            _init_repo(base, {"app.py": "x = 1\n"})
            created_paths: list[str] = []

            async def failing_runner(item, wt_path: str, port_base: int):
                created_paths.append(wt_path)
                if item == "boom":
                    raise RuntimeError("simulated exploit crash")
                await asyncio.sleep(0.05)
                return "ok"

            with self.assertRaises(RuntimeError):
                asyncio.run(
                    verify_workspaces.run_parallel_verifications(
                        ["ok1", "boom", "ok2"],
                        str(base),
                        failing_runner,
                        finding_id_fn=str,
                        max_workers=2,
                    )
                )
            self.assertTrue(created_paths)
            for wt_path in created_paths:
                self.assertFalse(os.path.exists(wt_path), f"Leaked after error: {wt_path}")

            # Now verify cancellation cleanup.
            cancel_paths: list[str] = []
            started = asyncio.Event()

            async def slow_runner(item, wt_path: str, port_base: int):
                cancel_paths.append(wt_path)
                started.set()
                await asyncio.sleep(10)

            async def _run_and_cancel():
                task = asyncio.create_task(
                    verify_workspaces.run_parallel_verifications(
                        ["c1", "c2"],
                        str(base),
                        slow_runner,
                        finding_id_fn=str,
                        max_workers=2,
                    )
                )
                await started.wait()
                await asyncio.sleep(0.02)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task

            asyncio.run(_run_and_cancel())
            self.assertTrue(cancel_paths)
            for wt_path in cancel_paths:
                self.assertFalse(os.path.exists(wt_path), f"Leaked after cancel: {wt_path}")

    def test_sparse_checkout_rules_are_inherited_by_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "session-sparse"
            _init_repo(base, {
                "services/auth/login.py": "print('auth')\n",
                "services/other/huge.py": "print('other')\n",
            })
            env = _git_env()
            subprocess.run(["git", "sparse-checkout", "init", "--no-cone"], cwd=base, env=env, check=True)
            subprocess.run(["git", "sparse-checkout", "set", "--no-cone", "services/auth"], cwd=base, env=env, check=True)

            wt = verify_workspaces.create_verify_worktree(str(base), "f-sparse", 0)
            try:
                self.assertTrue((Path(wt) / "services" / "auth" / "login.py").is_file())
                self.assertFalse((Path(wt) / "services" / "other" / "huge.py").exists())
            finally:
                verify_workspaces.remove_verify_worktree(str(base), wt)
            self.assertFalse(os.path.exists(wt))


if __name__ == "__main__":
    unittest.main()
