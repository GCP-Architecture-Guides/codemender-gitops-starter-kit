# 🔄 CodeMender Parallel Execution & Concurrency Architecture

This visual guide details how CodeMender handles parallel actions, distributed locks, and resource isolation across different operational scenarios.

---

## 📑 Scenarios Covered
1. [Scenario 1: Actions on the SAME Commit (Verify All, Verify + Fix Race Prevention)](#-scenario-1-actions-on-the-same-commit)
2. [Scenario 2: Actions on SEPARATE Commits (Parallel Scans & PR Verifications)](#-scenario-2-actions-on-separate-commits)
3. [Scenario 3: Enterprise Map-Reduce Finding Sharding](#-scenario-3-enterprise-map-reduce-finding-sharding)
4. [Summary Comparison Matrix](#-summary-comparison-matrix)

---

## 🟢 Scenario 1: Actions on the SAME Commit

> [!IMPORTANT]
> **Core Principle:** Any task modifying a workspace at `/tmp/session-{commit_sha}` MUST acquire a distributed Firestore lock on `workspace-{commit_sha}`.

### 1.1 Race Prevention (Verify + Fix at the Same Time)

If a developer clicks "Verify" and immediately clicks "Fix", or if two PR comments arrive simultaneously for the same commit:

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer / GitHub
    participant GW as Webhook / API Gateway
    participant FS as Firestore Distributed Lock
    participant W1 as Worker Task 1 (Verify)
    participant W2 as Worker Task 2 (Fix)
    participant Disk as Local Workspace /tmp

    Dev->>GW: 1. Trigger /verify finding-1
    GW->>W1: Spawn async task
    W1->>FS: acquire_lock(workspace-commit_sha)
    FS-->>W1: Lock Granted (timestamp)
    
    Dev->>GW: 2. Trigger /fix finding-2 (Simultaneous)
    GW->>W2: Spawn async task
    W2->>FS: acquire_lock(workspace-commit_sha)
    FS-->>W2: Lock Active (Rejected / Aborted)
    Note over W2: W2 logs warning and safely aborts to prevent git tree corruption

    W1->>Disk: Executes exploit test on original code
    W1->>FS: Updates finding status -> VERIFIED
    W1->>FS: release_lock(workspace-commit_sha)
    Note over FS: Lock released in finally block
```

---

### 1.2 How `/verify all` Runs (Sequential Finding Loop)

When verifying multiple findings on the same commit, the single task holds the lock and iterates sequentially with clean git workspace resets:

```mermaid
flowchart TD
    Start(["User runs /verify all"]) --> Lock["Acquire Lock: workspace-commit_sha"]
    Lock --> WInit["ensure_workspace: Checkout target commit"]
    
    subgraph Loop ["Iterate Through All Findings"]
        F1["Select Finding 1"] --> V1["Run: cm verify finding-1"]
        V1 --> Art1["Upload PoC Artifacts to GCS"]
        Art1 --> R1["Git Reset: git checkout HEAD -- ."]
        
        R1 --> F2["Select Finding 2"]
        F2 --> V2["Run: cm verify finding-2"]
        V2 --> Art2["Upload PoC Artifacts to GCS"]
        Art2 --> R2["Git Reset: git checkout HEAD -- ."]
        
        R2 --> FN["Select Next Finding..."]
    end
    
    WInit --> Loop
    Loop --> Rep["Build Consolidated Markdown Report"]
    Rep --> Comment["Post Unified Table to GitHub PR"]
    Comment --> Unlock["Release Lock: workspace-commit_sha"]
    Unlock --> EndNode(["Done"])
```

---

## 🔵 Scenario 2: Actions on SEPARATE Commits

> [!TIP]
> **Core Principle:** Tasks on different commits use different lock IDs (`workspace-c3b3...` vs `workspace-60ab...`) and completely isolated `/tmp` workspace folders. They execute 100% concurrently without blocking.

```mermaid
flowchart LR
    subgraph PR25 ["PR #25 - Go Application"]
        direction TB
        E1["Push / Comment on PR #25<br/>Commit: c3b3a8b3..."]
        --> L1["Lock: workspace-c3b3a8b3<br/>Status: GRANTED"]
        --> D1["Workspace: /tmp/session-c3b3a8b3<br/>Uses Pre-baked Go Toolchain"]
        --> BQ1["Log Go Tokens to BigQuery<br/>Task: cm_verify"]
        --> GH1["Post PoC Report to PR #25"]
        --> U1["Release Lock: workspace-c3b3a8b3"]
    end

    subgraph PR26 ["PR #26 - Python Flask XSS"]
        direction TB
        E2["Push / Comment on PR #26<br/>Commit: 60abdc86..."]
        --> L2["Lock: workspace-60abdc86<br/>Status: GRANTED"]
        --> D2["Workspace: /tmp/session-60abdc86<br/>Runs Flask on isolated socket"]
        --> BQ2["Log Python Tokens to BigQuery<br/>Task: cm_verify"]
        --> GH2["Post PoC Report to PR #26"]
        --> U2["Release Lock: workspace-60abdc86"]
    end

    PR25 -.->|Fully Parallel & Isolated| PR26
```

---

## ⚡ Scenario 3: Parallel Per-Finding PR Verification & Baseline Scan Sharding

CodeMender supports two complementary parallel fan-out modes:

### 3.1 Isolated Per-Finding PR `/verify` Worktrees (`backend/verify_workspaces.py`)

When a PR `/verify` command targets more than `PARALLEL_SHARDING_THRESHOLD` findings (default `4`) on a real git checkout (with `MAX_VERIFY_WORKERS > 1`, default `2`, clamped `1–4`), `codemender-backend` fans out safely inside the same container without sharing directories, `.exploit/` state, or localhost ports:

1. If CodeMender state is not yet hydrated from GCS, unique file paths are pre-indexed sequentially once so `.cm_project` and `state.db` are populated before worktrees spawn.
2. Each finding runs under `asyncio.Semaphore(MAX_VERIFY_WORKERS)` inside a detached `git worktree` (`/tmp/session-{sha}-{safe_fid}-{idx}`) that inherits any active sparse-checkout rules and receives a copied `.cm_project` plus a clean `.exploit/` folder.
3. Each shard receives a dedicated 20-port localhost block (`PORT` / `CM_VERIFY_PORT_BASE = 18000 + idx * 20` plus a matching `--context` range hint).
4. Worktrees are unconditionally removed in `finally` (`git worktree remove --force` + `shutil.rmtree` + `git worktree prune`), even on exceptions or `asyncio.CancelledError`.
5. `asyncio.gather` preserves deterministic row order for the consolidated PR comment table.

### 3.2 3-Stage Parallel Baseline Scan (`codemender-scan-job`)

For full-repository or mega-monorepo baseline scans, the thin GitHub Actions template (`templates/github-workflows/codemender-baseline-scan.yml.example`) orchestrates three Cloud Run Job stages (`7200s` timeout, reusing the same Docker image):

```mermaid
flowchart LR
    P["Stage 1: plan\n(scan_planner.py)\nWarm GCS profile cache\nEmit scan-plan.json"] --> S1["Stage 2: shard-01\n(max-parallel: 8)\ndeep_workers=2"]
    P --> S2["Stage 2: shard-02\nSparse checkout +\n1-hop deps"]
    P --> SN["Stage 2: shard-0N\nIsolated Cloud Run Job\nExit-50 tracked"]
    S1 --> C["Stage 3: consolidate\n(scan_consolidator.py)\nCross-shard dedup\nSARIF 2.1.0 + summary.md"]
    S2 --> C
    SN --> C
    C --> CS["GitHub Code Scanning\n(default SARIF upload)"]
    C -.->|opt-in create_issues=true| GH["GitHub Issues\n(REST API)"]
```

---

## ⚡ Scenario 4: Draft PR Iterative Commit Superseding & In-Place Reporting

When a developer rapidly pushes multiple commits to an active Draft PR (e.g. Commit B pushed while Commit A is still being analyzed):

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer
    participant GW as Webhook Gateway
    participant St as Active Tasks Registry
    participant W1 as Worker 1 (Commit A)
    participant W2 as Worker 2 (Commit B)
    participant GH as GitHub PR

    Dev->>GW: 1. Push Commit A to PR #45
    GW->>St: Set active_tasks["pr-45"] = "run-A"
    GW->>W1: Launch process_pr_scan_event(Commit A, run_id="run-A")
    W1->>W1: Cloning branch & running pre-checks...

    Dev->>GW: 2. Push Commit B to PR #45 (Newer Commit)
    GW->>St: Overwrite active_tasks["pr-45"] = "run-B"
    GW->>W2: Launch process_pr_scan_event(Commit B, run_id="run-B")

    Note over W1: W1 checks active_tasks["pr-45"] == "run-A" (Evaluates to False)
    W1-->>W1: Cleanly aborts before heavy LLM scan (Saves tokens!)

    W2->>W2: Cumulative diff: origin/main...HEAD (Includes Commits A + B)
    W2->>W2: Run cm find on complete delta
    W2->>GH: PATCH comment with anchor <!-- codemender-security-report -->
    Note over GH: Single pinned comment updated in-place without duplicate bot comments!
```

---

## 📊 Summary Comparison Matrix

| Concurrency Scenario | Lock ID Used | Workspace Path | Execution Mode | Behavior / Protection |
| :--- | :--- | :--- | :---: | :--- |
| **Verify + Fix on same PR** | `workspace-{head_sha}` | `/tmp/session-{head_sha}` | **Sequential / Mutex** | First task acquires lock; second task aborts to prevent git tree corruption. |
| **`/verify all` on same PR** | `workspace-{head_sha}` | `/tmp/session-{head_sha}` | **Sequential Loop** | 1 task holds lock, iterates findings, resets workspace between each test. |
| **Simultaneous PR #25 & PR #26** | `workspace-{sha1}`<br>`workspace-{sha2}` | `/tmp/session-{sha1}`<br>`/tmp/session-{sha2}` | **100% Parallel** | Independent locks & directories. Upgraded 4GB RAM handles both without OOM. |
| **Parallel PR `/verify` (`> 4` findings)** | `workspace-{head_sha}` | `/tmp/session-{sha}-{fid}-{idx}` (`git worktree`) | **Bounded Parallel** | `MAX_VERIFY_WORKERS` (default `2`, clamped `1–4`), isolated `.exploit/`, dedicated 20-port blocks (`18000 + idx * 20`), deterministic `finally` cleanup. |
| **Parallel Baseline Scan** | N/A (run ID scoped in GCS) | Ephemeral Cloud Run Job (`codemender-scan-job`) | **3-Stage Map-Reduce** | `plan` → up to `8` parallel shards (`max-parallel: 8`) → single-writer `consolidate` (SARIF + `summary.md`, opt-in REST issues). |
| **Iterative PR Commits** | `workspace-{head_sha}` | `/tmp/session-{head_sha}` | **Superseding Cancel** | Active task registry cancels older in-flight scan; updates pinned comment in-place. |
