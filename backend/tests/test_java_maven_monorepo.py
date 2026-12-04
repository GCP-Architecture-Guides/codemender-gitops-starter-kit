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

"""Tests for multi-module Java/Maven/Gradle profiling, sparse checkouts, scoring, and javac builds."""

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)


def _ensure_stubs():
    db_mod = sys.modules.get("database")
    if db_mod is None:
        db_mod = types.ModuleType("database")
        sys.modules["database"] = db_mod
    for name in ("update_scan_status", "log_token_usage", "get_scan_repo_name", "append_scan_step"):
        if not hasattr(db_mod, name):
            setattr(db_mod, name, lambda *args, **kwargs: None)


_ensure_stubs()
import cm_tools  # noqa: E402
import monorepo_profile  # noqa: E402
import scan_job_cli  # noqa: E402
import scan_planner  # noqa: E402
import verify_workspaces  # noqa: E402

HAS_GIT = shutil.which("git") is not None
HAS_JAVAC = shutil.which("javac") is not None and shutil.which("java") is not None


def _git_env() -> dict[str, str]:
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


def _build_maven_monorepo(repo_dir: Path) -> None:
    """Creates a realistic multi-module Maven git repository with sibling parent POM & BOM."""
    files = {
        ".mvn/maven.config": "-B -nsu\n",
        "mvnw": "#!/bin/sh\nexec mvn \"$@\"\n",
        "pom.xml": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.platform</groupId>
  <artifactId>platform-reactor</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>parent-pom</module>
    <module>bom</module>
    <module>libs/common</module>
    <module>services/auth-servlet</module>
    <module>services/billing</module>
  </modules>
</project>
""",
        "parent-pom/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.platform</groupId>
  <artifactId>platform-parent</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
</project>
""",
        "bom/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.platform</groupId>
  <artifactId>platform-bom</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
</project>
""",
        "services/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example.platform</groupId>
    <artifactId>platform-reactor</artifactId>
    <version>1.0.0</version>
  </parent>
  <artifactId>services-aggregator</artifactId>
  <packaging>pom</packaging>
</project>
""",
        "libs/common/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example.platform</groupId>
    <artifactId>platform-parent</artifactId>
    <version>1.0.0</version>
    <relativePath>../../parent-pom/pom.xml</relativePath>
  </parent>
  <artifactId>shared-core</artifactId>
</project>
""",
        "libs/common/src/main/java/com/example/common/InputHelper.java": """package com.example.common;

public final class InputHelper {
    private InputHelper() {}

    public static String normalize(String raw) {
        return raw == null ? "" : raw.trim();
    }
}
""",
        # Duplicate artifactId under a different groupId to verify groupId:artifactId disambiguation.
        "libs/other-core/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.other.vendor</groupId>
  <artifactId>shared-core</artifactId>
  <version>1.0.0</version>
</project>
""",
        "libs/other-core/src/main/java/com/other/Other.java": "package com.other;\npublic class Other {}\n",
        "services/auth-servlet/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example.platform</groupId>
    <artifactId>platform-parent</artifactId>
    <version>1.0.0</version>
    <relativePath>../../parent-pom/pom.xml</relativePath>
  </parent>
  <artifactId>auth-servlet</artifactId>
  <properties>
    <core.artifact>shared-core</core.artifact>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>${project.groupId}</groupId>
        <artifactId>platform-bom</artifactId>
        <version>1.0.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>${project.groupId}</groupId>
      <artifactId>${core.artifact}</artifactId>
    </dependency>
    <dependency>
      <groupId>org.mozilla</groupId>
      <artifactId>rhino</artifactId>
      <version>1.7.15</version>
    </dependency>
    <dependency>
      <groupId>commons-jelly</groupId>
      <artifactId>commons-jelly</artifactId>
      <version>1.0.1</version>
    </dependency>
  </dependencies>
</project>
""",
        "services/auth-servlet/src/main/java/com/example/auth/AuthServlet.java": """package com.example.auth;

import com.example.common.InputHelper;

public class AuthServlet {
    public static String greet(String user) {
        return "ok:" + InputHelper.normalize(user);
    }

    public static void main(String[] args) {
        String user = args.length > 0 ? args[0] : "guest";
        System.out.println(greet(user));
    }
}
""",
        "services/auth-servlet/src/main/java/com/example/auth/Audit.java": """package com.example.auth;

public class Audit {
    public static String tag() { return "audit"; }
}
""",
        "services/auth-servlet/src/test/java/com/example/auth/AuthServletTest.java": """package com.example.auth;
public class AuthServletTest {}
""",
        "services/billing/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.platform</groupId>
  <artifactId>billing-service</artifactId>
  <version>1.0.0</version>
</project>
""",
        "services/billing/src/main/java/com/example/billing/Invoice.java": """package com.example.billing;
public class Invoice {}
""",
        "testsuite/integration/AuthIT.java": "public class AuthIT {}\n",
        "integration-tests/SmokeITCase.java": "public class SmokeITCase {}\n",
        "services/auth-servlet/target/generated-sources/Gen.java": "public class Gen {}\n",
    }
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        fp = repo_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")

    env = _git_env()
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=env, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo_dir, env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init maven monorepo"], cwd=repo_dir, env=env, check=True)


class JavaMavenPruningAndPomTest(unittest.TestCase):
    def test_case_sensitive_jvm_test_pruning_keeps_production_classes(self):
        self.assertTrue(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/Audit.java"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/Submit.java"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/Latest.java"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("services/auth/src/main/groovy/Rule.groovy"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("services/web/index.jsp"))

        self.assertFalse(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/AuthTest.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/AuthTests.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/AuthIT.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/AuthITCase.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("services/auth/src/main/kotlin/AuthSpec.kt"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("testsuite/arquillian/Login.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("testsuites/e2e/Flow.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("integration-tests/Api.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("mod/generated-sources/Proto.java"))

    def test_empty_relative_path_does_not_default_to_parent_dir(self):
        xml = """<project>
          <parent>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-parent</artifactId>
            <version>3.3.0</version>
            <relativePath/>
          </parent>
          <artifactId>demo-api</artifactId>
        </project>"""
        meta = monorepo_profile._parse_pom_metadata(xml)
        self.assertEqual(meta["group_id"], "org.springframework.boot")
        self.assertEqual(meta["parent"]["relative_path"], "")
        self.assertTrue(meta["parent"]["has_relative_path_tag"])

    def test_cm_subprocess_env_forwards_jvm_and_maven_vars_only(self):
        env = cm_tools._cm_subprocess_env({
            "PATH": "/usr/bin",
            "GOOGLE_CLOUD_PROJECT": "example-project",
            "JAVA_HOME": "/usr/lib/jvm/java-17-openjdk-amd64",
            "MAVEN_OPTS": "-Xmx2g -XX:+UseG1GC",
            "MAVEN_ARGS": "-B -nsu",
            "GRADLE_OPTS": "-Xmx1g",
            "MAVEN_REPO_PASSWORD": "must-not-forward",
            "GITHUB_TOKEN": "ghs_secret_value_should_drop",
        })
        self.assertEqual(env.get("JAVA_HOME"), "/usr/lib/jvm/java-17-openjdk-amd64")
        self.assertEqual(env.get("MAVEN_OPTS"), "-Xmx2g -XX:+UseG1GC")
        self.assertEqual(env.get("MAVEN_ARGS"), "-B -nsu")
        self.assertEqual(env.get("GRADLE_OPTS"), "-Xmx1g")
        self.assertNotIn("MAVEN_REPO_PASSWORD", env)
        self.assertNotIn("GITHUB_TOKEN", env)

    def test_scan_planner_scores_java_servlet_and_rhino_ahead_of_generic_modules(self):
        servlet_score = scan_planner.score_component_attack_surface(
            "services/auth-servlet",
            [
                "services/auth-servlet/src/main/java/com/example/RhinoEvaluatorServlet.java",
                "services/auth-servlet/src/main/java/com/example/JellyTemplateFilter.java",
            ],
        )
        ui_score = scan_planner.score_component_attack_surface(
            "packages/web/public/components",
            [
                "packages/web/public/components/Button.tsx",
                "packages/web/public/components/ThemeIcon.tsx",
            ],
        )
        self.assertGreater(servlet_score, ui_score * 5)


@unittest.skipUnless(HAS_GIT, "git not installed")
class JavaMavenIntegrationTest(unittest.TestCase):
    def test_pom_resolution_sparse_checkouts_and_real_javac_in_parallel_worktrees(self):
        with tempfile.TemporaryDirectory() as tmp:
            origin_repo = Path(tmp) / "origin-maven"
            profile_root = Path(tmp) / "profiles"
            _build_maven_monorepo(origin_repo)

            # 1. Profile metadata extraction + neutral JVM/Rhino context hints.
            profile = monorepo_profile.profile_workspace(
                str(origin_repo),
                repo_name="example/java-platform",
                profile_root=str(profile_root),
                use_gcs_cache=False,
            )
            mod_map = json.loads((Path(profile["profile_dir"]) / "module-map.json").read_text(encoding="utf-8"))
            self.assertEqual(mod_map["java_coordinates"]["com.example.platform:shared-core"], "libs/common")
            self.assertEqual(mod_map["java_coordinates"]["com.other.vendor:shared-core"], "libs/other-core")
            self.assertEqual(mod_map["java_parents"]["services/auth-servlet"], "parent-pom")
            self.assertIn(".", mod_map["maven_build_roots"])

            auth_deps = mod_map["package_deps"]["services/auth-servlet"]
            self.assertIn("libs/common", auth_deps)
            self.assertIn("parent-pom", auth_deps)
            self.assertIn("bom", auth_deps)
            self.assertNotIn("libs/other-core", auth_deps)

            self.assertIn("Mozilla Rhino", profile["jvm_scripting_engines"])
            self.assertIn("Apache Commons Jelly", profile["jvm_scripting_engines"])
            self.assertIn("mvn -B -nsu -pl", profile["context_summary"])
            self.assertIn("Mozilla Rhino", profile["context_summary"])

            # Verify cached read returns identical Java metadata.
            cached = monorepo_profile.profile_workspace(
                str(origin_repo),
                repo_name="example/java-platform",
                profile_root=str(profile_root),
                use_gcs_cache=False,
            )
            self.assertTrue(cached["cache_hit"])
            self.assertEqual(cached["jvm_scripting_engines"], profile["jvm_scripting_engines"])

            # 2. Cone-mode sparse paths include sibling deps, sibling parent POM, BOM, and .mvn.
            sparse_dirs = monorepo_profile.compute_sparse_paths(
                str(origin_repo),
                ["services/auth-servlet/src/main/java/com/example/auth/AuthServlet.java"],
                profile_root=str(profile_root),
            )
            for expected in (".mvn", "bom", "libs/common", "parent-pom", "services/auth-servlet"):
                self.assertIn(expected, sparse_dirs)
            self.assertNotIn("services/billing", sparse_dirs)

            # 3. Stage 2 --no-cone checkout preserves root/ancestor POMs and .mvn wrapper config.
            shard_ws = Path(tmp) / "shard-clone"
            env = _git_env()
            subprocess.run(
                ["git", "clone", "-q", "--no-checkout", str(origin_repo), str(shard_ws)],
                env=env,
                check=True,
            )
            monorepo_profile.profile_workspace(
                str(shard_ws),
                repo_name="example/java-platform",
                profile_root=str(profile_root),
                use_gcs_cache=False,
            )
            scan_job_cli._checkout_shard_paths(
                str(shard_ws),
                ["services/auth-servlet"],
                token="",
                profile_root=str(profile_root),
            )
            for must_exist in (
                "pom.xml",
                "mvnw",
                ".mvn/maven.config",
                "services/pom.xml",
                "parent-pom/pom.xml",
                "bom/pom.xml",
                "libs/common/src/main/java/com/example/common/InputHelper.java",
                "services/auth-servlet/src/main/java/com/example/auth/AuthServlet.java",
            ):
                self.assertTrue((shard_ws / must_exist).is_file(), f"Missing in sparse shard: {must_exist}")
            self.assertFalse((shard_ws / "services" / "billing" / "pom.xml").exists())

            # 4. Real javac + java cross-module compile & run inside two parallel isolated worktrees.
            if HAS_JAVAC:
                async def _compile_and_run(label: str, wt_path: str, port_base: int) -> tuple[str, str, int]:
                    wt = Path(wt_path)
                    out_classes = wt / ".exploit" / "classes"
                    out_classes.mkdir(parents=True, exist_ok=True)
                    srcs = [
                        str(wt / "libs/common/src/main/java/com/example/common/InputHelper.java"),
                        str(wt / "services/auth-servlet/src/main/java/com/example/auth/AuthServlet.java"),
                    ]
                    comp = subprocess.run(
                        ["javac", "-d", str(out_classes), *srcs],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(comp.returncode, 0, comp.stderr)
                    run = subprocess.run(
                        ["java", "-cp", str(out_classes), "com.example.auth.AuthServlet", f"  {label}  "],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)
                    return label, run.stdout.strip(), port_base

                results = asyncio.run(
                    verify_workspaces.run_parallel_verifications(
                        ["alice", "bob"],
                        str(shard_ws),
                        _compile_and_run,
                        finding_id_fn=lambda x: f"java-{x}",
                        max_workers=2,
                    )
                )
                self.assertEqual(results, [("alice", "ok:alice", 18000), ("bob", "ok:bob", 18020)])


if __name__ == "__main__":
    unittest.main()
