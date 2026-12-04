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

"""Stdlib-only tests for parallel baseline scan planning, consolidation, and workflow templates."""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(BACKEND_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import scan_consolidator  # noqa: E402
import scan_job_cli  # noqa: E402
import scan_planner  # noqa: E402

_SHA_PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_INLINE_EXPR_RE = re.compile(r"\$\{\{.*?\}\}")


def _make_entries(num_packages: int, files_per_pkg: int, prefix: str = "packages") -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for p in range(num_packages):
        pkg_dir = f"{prefix}/pkg-{p:03d}"
        entries.append((f"{pkg_dir}/package.json", f"sha-m-{p}"))
        for f in range(files_per_pkg):
            entries.append((f"{pkg_dir}/src/file_{f:03d}.ts", f"sha-{p}-{f}"))
    return entries


class ScanPlannerTest(unittest.TestCase):
    def test_small_repo_uses_single_shard(self):
        entries = _make_entries(3, 10)  # 30 prod files
        plan = scan_planner.build_scan_plan("org/small", "main", entries)
        self.assertEqual(plan["effective_strategy"], "single_worker_full")
        self.assertEqual(len(plan["shards"]), 1)
        self.assertEqual(plan["shards"][0]["target_paths"], ["."])
        self.assertEqual(plan["deep_workers_per_shard"], 6)

    def test_large_repo_balances_lpt_shards_in_one_wave(self):
        entries = _make_entries(12, 50)  # 600 prod files -> 3 shards
        plan = scan_planner.build_scan_plan("org/large", "main", entries, max_parallel=8)
        self.assertEqual(plan["effective_strategy"], "sharded_full")
        self.assertEqual(len(plan["shards"]), 3)
        self.assertEqual(plan["selected_prod_files"], 600)
        counts = [s["estimated_files"] for s in plan["shards"]]
        self.assertEqual(max(counts) - min(counts), 0)
        self.assertLessEqual(len(plan["shards"]) * plan["deep_workers_per_shard"], 16)

    def test_mega_repo_default_top_k_and_full_sweep(self):
        entries = _make_entries(60, 50)  # 3,000 prod files
        entries += [(f"packages/auth-gateway/server/routes/login_{i}.ts", f"a{i}") for i in range(25)]
        entries.append(("packages/auth-gateway/package.json", "am"))

        top_k = scan_planner.build_scan_plan("org/mega", "main", entries, strategy="auto", max_parallel=8)
        self.assertEqual(top_k["effective_strategy"], "attack_surface_top_k")
        self.assertEqual(len(top_k["shards"]), 8)
        self.assertEqual(top_k["deep_workers_per_shard"], 2)
        all_targets = [tp for s in top_k["shards"] for tp in s["target_paths"]]
        self.assertIn("packages/auth-gateway", all_targets)

        full = scan_planner.build_scan_plan("org/mega", "main", entries, strategy="full_sharded_sweep", max_parallel=8)
        self.assertEqual(full["effective_strategy"], "full_sharded_sweep")
        self.assertGreaterEqual(len(full["shards"]), 10)
        self.assertEqual(full["selected_prod_files"], full["total_prod_files"])

    def test_extra_risk_tokens_env_and_weighting(self):
        with mock.patch.dict(os.environ, {"EXTRA_RISK_TOKENS": "processor:9,scriptable,bad-tok!:5,huge:99"}):
            parsed = scan_planner.parse_extra_risk_tokens()
        self.assertEqual(parsed, {"processor": 9, "scriptable": 5, "huge": 10})

        entries = _make_entries(60, 50)
        entries.append(("packages/custom-processor/package.json", "cp"))
        entries += [(f"packages/custom-processor/src/scriptable_{i}.ts", f"cs{i}") for i in range(20)]
        plan = scan_planner.build_scan_plan(
            "org/mega",
            "main",
            entries,
            strategy="auto",
            extra_risk_tokens="processor:10,scriptable:10",
        )
        all_targets = [tp for s in plan["shards"] for tp in s["target_paths"]]
        self.assertIn("packages/custom-processor", all_targets)
        md = scan_planner.render_scan_plan_markdown(plan, {"profile_hash": "abc123", "cache_hit": True})
        self.assertIn("processor:10", md)
        self.assertIn("cache-hit", md)

    def test_target_path_scopes_plan(self):
        entries = _make_entries(20, 30)  # 600 prod files
        plan = scan_planner.build_scan_plan("org/large", "main", entries, target_path="packages/pkg-001")
        self.assertEqual(plan["total_prod_files"], 30)
        self.assertEqual(plan["shards"][0]["target_paths"], ["packages/pkg-001"])


class ScanConsolidatorTest(unittest.TestCase):
    def test_consolidate_dedups_builds_sarif_and_flags_exit_50(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan_path = os.path.join(tmp, "scan-plan.json")
            with open(plan_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "effective_strategy": "sharded_full",
                    "shards": [
                        {"shard_id": "shard-01", "target_paths": ["services/auth"]},
                        {"shard_id": "shard-02", "target_paths": ["services/auth"]},
                        {"shard_id": "shard-03", "target_paths": ["services/billing"]},
                    ],
                }, fh)

            s1 = os.path.join(tmp, "shards", "shard-01")
            s2 = os.path.join(tmp, "shards", "shard-02")
            os.makedirs(s1)
            os.makedirs(s2)

            with open(os.path.join(s1, "shard-meta.json"), "w", encoding="utf-8") as fh:
                json.dump({"shard_id": "shard-01", "exit_code": 0, "incomplete": False, "duration_sec": 42, "finding_count": 2}, fh)
            with open(os.path.join(s2, "shard-meta.json"), "w", encoding="utf-8") as fh:
                json.dump({"shard_id": "shard-02", "exit_code": 50, "incomplete": True, "duration_sec": 120, "finding_count": 1}, fh)

            with open(os.path.join(s1, "findings.json"), "w", encoding="utf-8") as fh:
                json.dump([
                    {
                        "id": "a1",
                        "filepath": "services/auth/login.py",
                        "cwe": "CWE-89",
                        "title": "SQL injection in authenticateUser",
                        "start_line": 22,
                        "severity": "MEDIUM",
                    },
                    {
                        "id": "scaf",
                        "filepath": ".exploit/exploit.sh",
                        "cwe": "CWE-78",
                        "title": "Internal scaffold ignored",
                        "start_line": 1,
                        "severity": "HIGH",
                    },
                ], fh)
            with open(os.path.join(s2, "findings.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "incomplete": True,
                    "limit_reason": "duration_budget",
                    "findings": [
                        {
                            "id": "a2",
                            "FilePath": "./services/auth/login.py",
                            "CWE": "CWE-89",
                            "Title": "SQL injection in authenticateUser",
                            "StartLine": 23,
                            "Severity": "CRITICAL",
                        },
                    ],
                }, fh)

            out_dir = os.path.join(tmp, "out")
            stats = scan_consolidator.consolidate_directory(tmp + "/shards", plan_path, out_dir, "org/repo", "main")
            self.assertEqual(stats["finding_count"], 1)
            self.assertEqual(stats["sarif_result_count"], 1)
            self.assertTrue(stats["any_incomplete"])

            merged = json.load(open(os.path.join(out_dir, "findings.json"), encoding="utf-8"))
            self.assertEqual(merged[0]["severity"], "CRITICAL")
            self.assertEqual(merged[0]["source_shards"], ["shard-01", "shard-02"])

            sarif = json.load(open(os.path.join(out_dir, "codemender.sarif"), encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CWE-89")

            summary = open(os.path.join(out_dir, "summary.md"), encoding="utf-8").read()
            self.assertIn("Partial coverage detected", summary)
            self.assertIn("shard-02", summary)
            self.assertIn("shard-03", summary)
            self.assertIn("Missing", summary)

    def test_opt_in_rest_issue_publisher_deduplicates_against_open_issues(self):
        class _FakeResp:
            def __init__(self, data):
                self._data = data

            def raise_for_status(self):
                return None

            def json(self):
                return self._data

        class _FakeClient:
            def __init__(self):
                self.posted = []

            def get(self, url, params=None, headers=None):
                return _FakeResp([{
                    "number": 7,
                    "body": '<!-- codemender-finding-metadata\n{"id":"old","filepath":"app.py","cwe":"CWE-89","title":"SQL injection in login","start_line":10}\n-->',
                }])

            def post(self, url, json=None, headers=None):
                self.posted.append((url, json))
                return _FakeResp({"number": 8})

        fake = _FakeClient()
        res = scan_consolidator.publish_github_issues(
            "org/repo",
            "main",
            [
                {"id": "dup", "filepath": "app.py", "cwe": "CWE-89", "title": "SQL injection in login", "start_line": 10, "severity": "HIGH"},
                {"id": "new1", "filepath": "proxy.py", "cwe": "CWE-918", "title": "SSRF in fetchUrl", "start_line": 44, "severity": "CRITICAL"},
            ],
            token="ghs_dummy_token_value",
            client=fake,
        )
        self.assertEqual(res, {"created": 1, "skipped_existing": 1})
        self.assertEqual(len(fake.posted), 1)
        self.assertIn("/repos/org/repo/issues", fake.posted[0][0])
        self.assertIn("severity:critical", fake.posted[0][1]["labels"])

    def test_scan_job_cli_defaults_create_issues_false_and_passes_deep_workers(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            args = scan_job_cli.build_parser().parse_args(["--action", "consolidate", "--bucket", "b"])
        self.assertFalse(args.create_issues)
        cmd = scan_job_cli._build_cm_find_cmd("packages/auth", "gemini-4-hydrogen", 2, "45m")
        self.assertIn("--bypass-warning", cmd)
        self.assertIn("--deep-workers", cmd)
        self.assertIn("2", cmd)


class WorkflowTemplatesSecurityTest(unittest.TestCase):
    TEMPLATES = (
        os.path.join(REPO_ROOT, ".github", "workflows", "codemender-wif.yml.example"),
        os.path.join(REPO_ROOT, "templates", "github-workflows", "codemender-baseline-scan.yml.example"),
    )

    def test_all_actions_are_full_sha_pinned_and_no_inline_expressions_in_run(self):
        for path in self.TEMPLATES:
            with self.subTest(template=os.path.relpath(path, REPO_ROOT)):
                wf = yaml.safe_load(open(path, encoding="utf-8"))
                self.assertIn("permissions", wf)
                for job_name, job in (wf.get("jobs") or {}).items():
                    for step in job.get("steps") or []:
                        uses = step.get("uses")
                        if uses:
                            self.assertRegex(uses, _SHA_PIN_RE, f"{job_name}: unpinned action {uses}")
                        run_body = step.get("run")
                        if run_body:
                            self.assertIsNone(
                                _INLINE_EXPR_RE.search(run_body),
                                f"{job_name}: inline expression in run block: {run_body}",
                            )
                            res = subprocess.run(["/bin/bash", "-n"], input=run_body, text=True, capture_output=True)
                            self.assertEqual(res.returncode, 0, f"{job_name}: bash -n failed: {res.stderr}")

    def test_baseline_template_defaults_and_least_privilege(self):
        path = self.TEMPLATES[1]
        wf = yaml.safe_load(open(path, encoding="utf-8"))
        self.assertEqual(wf["permissions"], {})
        triggers = wf.get("on", wf.get(True))
        inputs = triggers["workflow_dispatch"]["inputs"]
        self.assertFalse(inputs["create_issues"]["default"])
        self.assertTrue(inputs["upload_sarif"]["default"])
        self.assertEqual(wf["jobs"]["scan-shard"]["strategy"]["max-parallel"], 8)
        self.assertFalse(wf["jobs"]["scan-shard"]["strategy"]["fail-fast"])
        self.assertEqual(wf["jobs"]["plan"]["permissions"], {"id-token": "write"})
        self.assertEqual(
            wf["jobs"]["consolidate"]["permissions"],
            {"id-token": "write", "contents": "read", "security-events": "write"},
        )


if __name__ == "__main__":
    unittest.main()
