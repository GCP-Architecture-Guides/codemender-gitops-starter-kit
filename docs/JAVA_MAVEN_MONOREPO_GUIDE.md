# Java, Maven & Gradle Enterprise Monorepo Guide

This guide explains how CodeMender profiles, sparse-checks out, prioritizes, and verifies large multi-module JVM repositories (Maven, Gradle, Kotlin, Groovy, JSP, and embedded JVM scripting runtimes).

## 1. Multi-Module Maven & Gradle Profiling

During Stage 1 baseline planning (`scan_job_cli.py --action plan`) or PR workspace preparation (`monorepo_profile.profile_workspace()`), manifest blobs are prefetched in a single packfile on `--filter=blob:none --no-checkout` partial clones (including `pom.xml`, `build.gradle(.kts)`, `settings.gradle(.kts)`, `gradle.properties`, `libs.versions.toml`, and `build.xml`).

The profiler writes `module-map.json` inside the cached GCS `_repo_profiles/` bundle with:
- **`java_coordinates`:** Disambiguated `groupId:artifactId -> module_dir` mapping (inheriting `<parent><groupId>` when omitted on child POMs and resolving `${project.groupId}`, `${project.parent.groupId}`, and `<properties>` references).
- **`java_modules`:** Backwards-compatible `artifactId -> module_dir` (and Gradle `:sub:module -> sub/module`) map.
- **`java_parents`:** Resolved `<parent>` module paths respecting Maven `<relativePath>` semantics (defaulting to `../pom.xml` when omitted; skipping local traversal when `<relativePath/>` is empty and matching reactor coordinates when present).
- **`package_deps`:** 1-hop sibling dependencies from `<dependencies>`, `<dependencyManagement>` BOM imports (`<type>pom</type><scope>import</scope>`), Gradle `project(':...')` references, and non-ancestor sibling parent POM directories (for example `../parent-pom`).
- **`maven_build_roots`:** Aggregator reactor roots containing `<modules>` or root `pom.xml`.
- **`jvm_scripting_engines`:** Detected embedded JVM scripting or template libraries (such as Mozilla Rhino, Apache Groovy, Apache Commons Jelly/JEXL, Spring Expression / SpEL, OGNL, FreeMarker, Velocity, and Nashorn).

## 2. Sparse-Checkout Rules (`--cone` and `--no-cone`)

Multi-module Maven builds fail immediately with `Non-resolvable parent POM` if ancestor POMs, sibling parent POMs, or wrapper configs are missing:

| Flow | Git Sparse Mode | How Ancestor POMs & Wrappers Are Materialized |
| :--- | :--- | :--- |
| PR `/verify` & `/fix` (`git_manager.py`) | `--cone` | Git cone mode automatically includes direct files in root and every ancestor directory (`pom.xml`, `services/pom.xml`, `mvnw`, `settings.gradle(.kts)`). `compute_sparse_paths()` additionally appends sibling `<parent>` directories, 1-hop dependencies, `.mvn`, and `gradle` when tracked. |
| Parallel baseline shards (`scan_job_cli.py`) | `--no-cone` | `compute_maven_gradle_ancestor_files()` emits explicit anchored patterns (`/pom.xml`, `/<ancestor>/pom.xml`, `/mvnw`, `/settings.gradle(.kts)`, `/.mvn/**`, `/gradle/**`) alongside shard paths and 1-hop sibling deps. |

## 3. Production File Pruning

`is_pruned_production_file()` skips test suites and build artifacts without dropping valid production classes:
- **Excluded directories:** `testsuite`, `testsuites`, `test_suites`, `integration-test`, `integration-tests`, `integrationtest`, `generated-sources`, `generated-test-sources`, `target`, `build`, `.gradle`, `test`, `tests`.
- **Case-sensitive JVM test filename suffixes:** `Test.java`, `Tests.java`, `TestCase.java`, `IT.java`, `ITCase.java`, `Test.kt`, `Tests.kt`, `Spec.kt`, `Test.groovy`, `Spec.groovy`. Matching is case-sensitive so production files such as `Audit.java`, `Submit.java`, `Init.java`, or `Latest.java` are never pruned.

## 4. Attack-Surface Scoring & Custom Domain Tokens

`scan_planner.py` treats `src/main/java/`, `src/main/kotlin/`, and `src/main/groovy/` as server production layouts alongside `/server/`, and boosts common JVM security boundaries (`servlet`, `filter`, `interceptor`, `processor`, `evaluator`, `rhino`, `groovy`, `jelly`, `ognl`, `spel`, `jndi`, `ldap`, `jdbc`, `reflection`, `classloader`, `jaxb`, `xstream`, `xslt`, `xpath`, `multipart`, `privilege`, `impersonate`, `tenant`, `sandbox`, `spoke`).

To prioritize repository-specific frameworks or package conventions without changing code, pass `extra_risk_tokens` in `codemender-baseline-scan.yml` (or set `EXTRA_RISK_TOKENS`, e.g. `processor:8,scriptable:7,dispatcher:6`).

## 5. Runtime Environment, Offline `.m2` Caching & Parallel Verify

- **Allowlisted JVM env vars:** `cm_tools.py` forwards `JAVA_HOME`, `MAVEN_OPTS`, `MAVEN_ARGS`, `M2_HOME`, `GRADLE_USER_HOME`, and `GRADLE_OPTS` while keeping GitHub tokens and secrets stripped.
- **Bounded JVM heap:** `Dockerfile` sets `MAVEN_OPTS="-Xmx2g -XX:+UseG1GC"` and pre-creates `/home/codemender/.m2` owned by unprivileged `USER codemender`, preventing concurrent parallel `/verify` worktrees (`MAX_VERIFY_WORKERS=2`) from exhausting container memory.
- **Offline enterprise dependencies:** For private Maven/Gradle registries behind a VPC, extend the base image (or hydrate a pre-warmed `.m2/repository` archive during startup) and connect via Direct VPC egress per [`enterprise_private_gitops_vpc_architecture.md`](../enterprise_private_gitops_vpc_architecture.md). When running concurrent Maven builds inside isolated `/verify` worktrees against a shared `~/.m2`, pass `-Dmaven.repo.local=<worktree-local-m2>` or use Maven 3.9+ file locking (`-B -nsu -o`).
- **Embedded JVM scripting context:** When `module-map.json` detects libraries like Rhino, Groovy, or Jelly, the neutral runtime profile automatically instructs `cm` to evaluate server-side scripts and templates in a JVM context rather than assuming Node.js/V8.
- **Regional residency & CMEK:** If your environment enforces CMEK (`CM_KMS_KEY`) or strict data residency, use a regional Vertex AI endpoint (such as `us` or `eu`) rather than `GOOGLE_CLOUD_LOCATION=global`, because `cm` rejects CMEK with the global endpoint.
