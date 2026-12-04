# Large Repository & Monorepo Scaling Architecture

Running CodeMender (`cm`) out of the box against a 100k+ file monorepo surfaces steep scaling bottlenecks: tens of thousands of candidate files (~35+ hours for a single-worker `--deep` sweep), omitted `.tsx`/`.jsx`/`.mjs`/`.cjs` extensions, 1.68 GB RSS spikes from unscoped text search, 6m 51s (`411s`) pre-session `cm fix` indexing stalls, and multi-minute `git log -S` or partial-clone promisor fetch hangs.

This document summarizes the empirical findings from open-source monorepo validation (`elastic/kibana` and `keycloak/keycloak`) that shape this starter kit's Cloud Run sizing, profiling cache, sparse-checkout scoping, and default model configuration.

---

## 1. Headline Empirical Benchmarks (`elastic/kibana`, ~138.7k Files)

| Dimension | Unoptimized Baseline | Tuned Monorepo Pipeline | Impact |
| :--- | :--- | :--- | :--- |
| **Cold-cache manifest planning** | `>11m` stall (`git cat-file --batch` on 4,750 promisor blobs) | `--no-cone` sparse manifest checkout (`423 KiB` single packfile in `2s`) | **`11s` script / `23.6s` container / `48s` GHA** |
| **Worker peak RSS (`cm find`)** | `1,685 MB` (unscoped `grep_search`, ~5s/call) | `--enable-bash` (`git grep` / `rg`, ~46 ms/call) | **88–95% lower RAM** (`76–188 MB`) |
| **PR diff gate re-scan** | 29-file TS PR fanned out to `16,728` 1-hop neighbor matches | Tiered `--diff-max-neighbors` (`0` on `mega`) + test pruning | **`38s` (`15.4k` tokens)** |
| **`cm verify` tokens (no `node_modules`)** | `4.58M` tokens / 54 turns | Neutral GCS profile + Node 24 native TS `module.registerHooks` loader | **10.3x fewer tokens** (`443k` tok / 22 turns) |
| **`cm fix` pre-session indexing** | `411s` (`6m 51s`) on 138k-file tree | `git sparse-checkout` scoped worktree (~2.3k files) | **68.5x faster startup** (`6s`) & **46% less RSS** |
| **React / TypeScript coverage** | `.tsx`, `.jsx`, `.mjs`, `.cjs` omitted | Explicitly included in `scan.extensions.include` and PR gate filter | Recovers **27,770 `.tsx` files** |

---

## 2. Automatic Scale Tiers (`backend/monorepo_profile.py`)

`classify_repo_scale(total_tracked_files, pruned_prod_files)` adapts worker parameters deterministically:

| Tier | Threshold | Recommended `deep_workers` | `--diff-max-neighbors` | Sparse Checkout (`verify` / `fix`) |
| :--- | :--- | :---: | :---: | :---: |
| **`small`** | `<= 250` prod and `<= 2,500` tracked | `6` | `10` | Off |
| **`large`** | `251–2,500` prod or `2,501–10,000` tracked | `4` | `3` | If `> 10,000` tracked |
| **`mega`** | `> 2,500` prod or `> 10,000` tracked | `4` (`2`/shard in 8-way wave) | `0` | **On** (target package + up to 25 1-hop sibling deps) |

### Key Profiling Components
- **Promisor-safe manifest reads (`read_manifest_blobs`):** Checks direct files on disk first; on `--filter=blob:none --no-checkout` partial clones (`remote.origin.promisor=true`), runs `git sparse-checkout set --no-cone` over manifest globs to pull all manifests in a single packfile (~2s on Kibana's 4,750 manifests) before falling back to `git cat-file --batch`.
- **Sparse-invariant profile hashes (`compute_profile_hash`):** Hashes root and depth-1 manifest blob SHAs via `git ls-tree -z HEAD` (zero blob fetches), yielding identical cache keys across full checkouts, narrowed sparse cones, and `--no-checkout` partial clones.
- **Polyglot module maps & 1-hop dependencies (`extract_workspace_metadata`):** Extracts JS/TS workspace aliases (`package.json`, `kibana.jsonc`, `tsconfig*.json`), Python roots (`pyproject.toml`, `setup.py`), Go modules (`go.mod`), and Maven/Gradle modules (`pom.xml`, `settings.gradle(.kts)`, `build.gradle(.kts)`), caching `package_deps` in `module-map.json` outside the working tree (`gs://<bucket>/_repo_profiles/<repo>/profile-<hash>.tar.zst`).
- **Unified Node 24 LTS loader (`node24-ts-loader.mjs`):** Resolves workspace aliases from `module-map.json`, remaps `.js` relative imports to `.ts`/`.tsx`, strips TypeScript types natively via `module.stripTypeScriptTypes`, and optionally stubs absent third-party packages when `CM_AUTO_STUB_MISSING=1`.
- **Configurable PR skip prefixes (`SCAN_SKIP_PREFIXES`):** Set `SCAN_SKIP_PREFIXES=""` to scan all paths when application code lives under `backend/` or `frontend/`.

---

## 3. Multi-Model Benchmark Justification (`gemini-4-hydrogen` Default)

Controlled `cm find --deep` benchmark on the same 11 production TypeScript files in `elastic/kibana` (2 audited core CWEs: `CWE-918` SSRF across 2 files + `CWE-409` unbounded ZIP decompression):

| Model | Workers | Wall Time | Files Done | Avg Tok / File | `CWE-918` SSRF | `CWE-409` Zip Bomb | Hallucinated FPs | Core Recall |
| :--- | :---: | ---: | :---: | ---: | :---: | :---: | :---: | :---: |
| **`gemini-4-hydrogen`** *(default)* | 5 | `6m 45s`\* | `9/11` | **45.1k** | **Yes (both files)** | **Yes (100% conf)** | **0** | **100% (2/2)** |
| `gemini-3.8-flash` | 8 | `3m 46s` | `11/11` | 64.0k | Yes | No | **0** | 50% (1/2) |
| `gemini-3.8-flash-cyber` | 8 | **`3m 39s`** | `11/11` | 71.1k | Yes | No | **0** | 50% (1/2) |
| `gemini-4-neon` | 3 | `8m 00s` | `6/11` | 72.8k | Timed out | Timed out | **0** | 0% (3 `LOW` DoS) |
| `gemini-4-carbon` | 5 | `12m 00s` | `5/11` | ~108.0k | Yes | Timed out | **0** | 50% (1/2) |
| `gemini-4-argon` | 8 | `7m 00s` | `6/11` | 49.8k | Queued | Queued | **0** | — |

*\*Finished all 3 core findings by ~4m 40s under parallel benchmark contention. Also produced a complete, test-backed `+384/-15` SSRF fix in `cm fix`.*

---

## 4. Live Cloud Run Gen2 Reference Runs (`cm v0.26.0`, `8 vCPU / 32 GiB`)

- **TypeScript monorepo (`elastic/kibana` — `138,707` tracked / `75,506` prod files, `4,750` manifests, `2,280` JS/TS aliases):**
  - Cold Stage 1 plan + GCS profile (`45.64 KiB` `.tar.zst`): **`23.6s` container (`11s` script, `48s` GHA)**.
  - 8 parallel shards (`DEEP_WORKERS=2`/shard = 16 global sessions, `600` top-risk files): **`569/569` candidate files succeeded** (`31` Tier-0 pruned, **`0` failed**, `0` errors), **`13,996,900` tokens** (`24.6k`/file, **`60.2%` cached**), `2.14s`/file Stage 2 wall (**`28m 27s`** end-to-end incl. consolidation), **`23` deduplicated findings** (`3` High, `15` Medium, `5` Low).
  - Extrapolating `2.14s`/file and `24.6k` tok/file across all `75,506` prod files (~`71.6k` post-Tier-0) confirms a full sweep would take **~43 hours and ~1.76B tokens** — motivating attack-surface Top-K baseline scanning plus fast PR diff gates.
- **Java Maven monorepo (`keycloak/keycloak` — `13,627` tracked / `6,848` prod files, `185` Maven modules, `113` 1-hop dep maps):**
  - Cold Stage 1 plan + GCS profile (`8.4 KiB` `.tar.zst`): **`52s` GHA**.
  - All 8/8 shards started in **`1.2s–3.5s`** on a warm image digest and finished end-to-end in **`17m 24s`** (`14` deduplicated findings; prompted adding `testsuite`/`testsuites` to `EXCLUDED_DIRS`).

### Cloud Run Gen2 Sizing & Operational Notes
- **Scale-to-zero economics:** Default `--sizing monorepo` (`8 vCPU / 32 GiB`, `--min-instances=0`) incurs `$0` idle cost. Typical regional quotas easily support 8-way waves (`64 vCPU / 256 GiB` peak; e.g. `us-west1` defaults to `3,000 vCPU / 6,000 GiB`).
- **Avoid pushing a new image digest mid-wave:** Cached digests start in `1–8s`, while a brand-new multi-language image digest incurs a one-time Cloud Run image unpack (~`2m 29s` observed).
- **Strict Go `yaml.v3` schemas:** `cm` parses `config.yaml` with YAML 1.2 (`yaml.v3`), so booleans like `execution.stall_detection` must be literal `true`/`false` (not YAML 1.1 `on`/`off`). Keep `tools.confirm_*` and `execution.interactive_mode` in user-level `~/.codemender/config.yaml` (repo-level overrides are intentionally ignored by `cm`).
- **Vertex AI global routing:** Helper SDK clients must route `gemini-3*` and `gemini-4*` models to `location="global"`. (Note: `cm` CMEK keys require a matching regional endpoint such as `us` or `eu`, not `global`.)
