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

"""Neutral monorepo runtime profiling, GCS profile caching, and sparse-checkout helpers."""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import gcs_helpers

logger = logging.getLogger(__name__)

_DEFAULT_MONOREPO_FILE_THRESHOLD = 10000
_MANIFEST_NAMES = (
    "package.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "package-lock.json",
    "tsconfig.json",
    "pyproject.toml",
    "requirements.txt",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Cargo.toml",
)
_WORKSPACE_PROFILE_DIRS: dict[str, str] = {}

NODE24_TS_LOADER_SOURCE = """// Node 24 LTS native TypeScript + optional offline missing-module stub loader.
import fs from 'node:fs';
import module from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];
const STUB_PREFIX = 'cm-stub:';

function resolveExistingFile(candidate) {
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    return candidate;
  }
  for (const ext of EXTENSIONS) {
    if (fs.existsSync(candidate + ext) && fs.statSync(candidate + ext).isFile()) {
      return candidate + ext;
    }
  }
  if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) {
    for (const ext of EXTENSIONS) {
      const idx = path.join(candidate, 'index' + ext);
      if (fs.existsSync(idx) && fs.statSync(idx).isFile()) {
        return idx;
      }
    }
  }
  return null;
}

module.registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if ((specifier.startsWith('./') || specifier.startsWith('../') || specifier.startsWith('/')) && context.parentURL) {
        const parentDir = path.dirname(fileURLToPath(context.parentURL));
        const resolved = resolveExistingFile(path.resolve(parentDir, specifier));
        if (resolved) {
          return { shortCircuit: true, url: pathToFileURL(resolved).href };
        }
      }
      if (process.env.CM_AUTO_STUB_MISSING === '1' && !specifier.startsWith('node:')) {
        return { shortCircuit: true, url: STUB_PREFIX + encodeURIComponent(specifier), format: 'module' };
      }
      throw err;
    }
  },
  load(url, context, nextLoad) {
    if (url.startsWith(STUB_PREFIX)) {
      return {
        shortCircuit: true,
        format: 'module',
        source: `
const makeProxy = () => new Proxy(function () { return makeProxy(); }, {
  get(_t, prop) { return prop === 'then' ? undefined : makeProxy(); },
  apply() { return makeProxy(); },
  construct() { return makeProxy(); }
});
export default makeProxy();
`,
      };
    }
    if (url.endsWith('.ts') || url.endsWith('.tsx') || url.endsWith('.mts') || url.endsWith('.cts')) {
      const filePath = fileURLToPath(url);
      const raw = fs.readFileSync(filePath, 'utf8');
      const stripped = module.stripTypeScriptTypes(raw, { mode: 'strip' });
      return { shortCircuit: true, format: 'module', source: stripped };
    }
    return nextLoad(url, context);
  },
});
"""


def _safe_repo_slug(repo_name: str | None) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", (repo_name or "local").strip("/"))
    return slug or "local"


def _profile_base_dir(profile_root: str | None = None) -> Path:
    if profile_root:
        return Path(profile_root)
    cm_home = os.environ.get("CM_HOME") or os.path.join(os.path.expanduser("~"), ".codemender")
    return Path(cm_home) / "profiles"


def _workspace_map_path(profile_root: str | None = None) -> Path:
    return _profile_base_dir(profile_root) / "workspace_map.json"


def _record_workspace_profile(workspace_path: str, profile_dir: str, profile_root: str | None = None) -> None:
    resolved_ws = str(Path(workspace_path).resolve())
    _WORKSPACE_PROFILE_DIRS[resolved_ws] = profile_dir
    map_path = _workspace_map_path(profile_root)
    try:
        map_path.parent.mkdir(parents=True, exist_ok=True)
        existing = {}
        if map_path.is_file():
            existing = json.loads(map_path.read_text(encoding="utf-8") or "{}")
        existing[resolved_ws] = profile_dir
        map_path.write_text(json.dumps(existing, sort_keys=True), encoding="utf-8")
    except Exception as err:
        logger.debug(f"Could not persist workspace profile map at {map_path}: {err}")


def render_cm_config_yaml(default_model: str = "gemini-4-hydrogen") -> str:
    """Renders valid ~/.codemender/config.yaml aligned with CodeMender CLI v0.25.0 structs."""
    safe_model = re.sub(r'[^A-Za-z0-9._:@/-]', '', (default_model or "gemini-4-hydrogen").strip()) or "gemini-4-hydrogen"
    return (
        "# CodeMender CLI configuration.\n"
        f'model: "{safe_model}"\n\n'
        "scan:\n"
        "  extensions:\n"
        '    include: [".py", ".java", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".cc", ".cpp", ".h", ".rb", ".php", ".sh", ".tf"]\n'
        '    exclude: [".min.js", ".generated.go", ".pb.go", ".d.ts", ".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx"]\n'
        '  exclude_dirs: ["node_modules", ".git", "dist", "build", "coverage", "__pycache__", ".venv", "venv", "target", "vendor"]\n'
        "  max_file_size_kb: 500\n"
        "  incremental: true\n\n"
        "output:\n"
        "  format: table\n"
        "  plain: true\n\n"
        "tools:\n"
        "  confirm_commands: false\n"
        "  confirm_writes: false\n\n"
        "execution:\n"
        "  interactive_mode: false\n"
        "  stall_detection: true\n\n"
        "security:\n"
        "  trust_repo_instructions: false\n"
    )


def render_command_policy_yaml() -> str:
    """Renders valid ~/.codemender/command_policy.yaml (block_patterns) for offline Cloud Run runs."""
    return (
        "# Command execution policy for headless Cloud Run workers.\n"
        "block_patterns:\n"
        '  - "rm -rf /"\n'
        '  - "yarn install"\n'
        '  - "npm install"\n'
        '  - "pnpm install"\n'
        '  - "pip install"\n'
        '  - "curl .*\\\\|.*sh"\n'
        '  - "wget .*\\\\|.*sh"\n'
    )


def count_workspace_files(workspace_path: str) -> int:
    """Counts repository source files via `git ls-files`, falling back to a bounded walk."""
    ws = Path(workspace_path)
    if not ws.is_dir():
        return 0
    try:
        res = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ws,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if res.returncode == 0 and res.stdout:
            return len([p for p in res.stdout.split(b"\x00") if p])
    except Exception as err:
        logger.debug(f"git ls-files count failed in {workspace_path}: {err}")

    total = 0
    for _root, dirs, files in os.walk(ws):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"}]
        total += len(files)
    return total


def _collect_manifest_paths(ws: Path) -> list[Path]:
    found: list[Path] = []
    manifest_set = set(_MANIFEST_NAMES)
    for name in _MANIFEST_NAMES:
        candidate = ws / name
        if candidate.is_file():
            found.append(candidate)
    for child in sorted(ws.iterdir()) if ws.is_dir() else ():
        if not child.is_dir() or child.name in {".git", "node_modules", ".venv", "dist", "build"}:
            continue
        for name in manifest_set:
            candidate = child / name
            if candidate.is_file():
                found.append(candidate)
    return sorted(found, key=lambda p: p.relative_to(ws).as_posix())


def _parse_ls_tree_z(raw: bytes) -> list[tuple[str, str, str]]:
    """Parses `git ls-tree -z` output into `(obj_type, sha, rel_path)` tuples."""
    parsed: list[tuple[str, str, str]] = []
    for entry in raw.split(b"\x00"):
        if not entry or b"\t" not in entry:
            continue
        meta, path_b = entry.split(b"\t", 1)
        parts = meta.decode("ascii", errors="ignore").split()
        if len(parts) != 3:
            continue
        _, obj_type, sha = parts
        rel = path_b.decode("utf-8", errors="surrogateescape")
        parsed.append((obj_type, sha, rel))
    return parsed


def _git_manifest_shas(ws: Path) -> tuple[bool, list[tuple[str, str]], list[str]]:
    """Reads root and depth-1 manifest blob SHAs from Git trees without fetching promisor blobs."""
    if not (ws / ".git").exists():
        return False, [], []
    skip_dirs = {".git", "node_modules", ".venv", "dist", "build"}
    manifest_set = set(_MANIFEST_NAMES)
    try:
        root_res = subprocess.run(
            ["git", "ls-tree", "-z", "HEAD"],
            cwd=ws,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if root_res.returncode != 0:
            return False, [], []
        root_entries = _parse_ls_tree_z(root_res.stdout)
        manifests: list[tuple[str, str]] = []
        top_dirs: list[str] = []
        top_names: list[str] = []
        for obj_type, sha, rel in root_entries:
            if rel != ".git":
                top_names.append(rel)
            if obj_type == "blob" and rel in manifest_set:
                manifests.append((rel, sha))
            elif obj_type == "tree" and rel not in skip_dirs:
                top_dirs.append(f"{rel}/")

        for i in range(0, len(top_dirs), 200):
            chunk = top_dirs[i : i + 200]
            sub_res = subprocess.run(
                ["git", "ls-tree", "-z", "HEAD", "--", *chunk],
                cwd=ws,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if sub_res.returncode != 0:
                return False, [], []
            for obj_type, sha, rel in _parse_ls_tree_z(sub_res.stdout):
                if obj_type == "blob" and rel.rsplit("/", 1)[-1] in manifest_set:
                    manifests.append((rel, sha))
        manifests.sort(key=lambda item: item[0])
        return True, manifests, sorted(top_names)
    except Exception as err:
        logger.debug(f"git ls-tree manifest hash failed in {ws}: {err}")
        return False, [], []


def compute_profile_hash(workspace_path: str) -> str:
    """Computes a deterministic SHA-256 prefix over sorted root and top-level manifests.

    In Git repositories this hashes blob SHAs from `git ls-tree HEAD` so the hash is identical
    across full checkouts, narrowed sparse checkouts, and `--filter=blob:none --no-checkout`
    partial clones without triggering per-blob promisor fetches.
    """
    ws = Path(workspace_path)
    hasher = hashlib.sha256()
    if not ws.is_dir():
        return hasher.hexdigest()[:16]

    used_git, git_manifests, top_names = _git_manifest_shas(ws)
    if used_git:
        if git_manifests:
            for rel, sha in git_manifests:
                hasher.update(rel.encode("utf-8"))
                hasher.update(b"\x00")
                hasher.update(sha.encode("ascii"))
                hasher.update(b"\x00")
        else:
            hasher.update("\n".join(top_names).encode("utf-8"))
        return hasher.hexdigest()[:16]

    manifests = _collect_manifest_paths(ws)
    for path in manifests:
        rel = path.relative_to(ws).as_posix()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        try:
            hasher.update(path.read_bytes())
        except OSError:
            pass
        hasher.update(b"\x00")

    if not manifests:
        top_entries = sorted(p.name for p in ws.iterdir() if p.name != ".git")
        hasher.update("\n".join(top_entries).encode("utf-8"))
    return hasher.hexdigest()[:16]


def _detect_languages(ws: Path, sample_limit: int = 500) -> list[str]:
    langs: set[str] = set()
    ext_map = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".go": "go",
        ".java": "java",
        ".tf": "terraform",
        ".rb": "ruby",
        ".php": "php",
        ".rs": "rust",
    }
    seen = 0
    for _root, dirs, files in os.walk(ws):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "dist", "build"}]
        for fname in files:
            ext = Path(fname).suffix.lower()
            if ext in ext_map:
                langs.add(ext_map[ext])
            seen += 1
            if seen >= sample_limit:
                return sorted(langs)
    return sorted(langs)


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> bool:
    """Extracts a .tar.zst or .tar.gz archive safely with path-traversal protection."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    if archive_path.name.endswith(".tar.zst"):
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            return False
        res = subprocess.run(
            ["tar", "--use-compress-program=zstd", "-xf", str(archive_path), "-C", str(dest_dir)],
            capture_output=True,
            timeout=60,
            check=False,
        )
        return res.returncode == 0 and (dest_dir / "profile.json").is_file()

    with tarfile.open(archive_path, "r:gz") as tf:
        try:
            tf.extractall(dest_dir, filter="data")
        except TypeError:
            base = dest_dir.resolve()
            for member in tf.getmembers():
                target = (dest_dir / member.name).resolve()
                if not str(target).startswith(str(base) + os.sep) and target != base:
                    raise ValueError(f"Unsafe archive member path: {member.name}")
            tf.extractall(dest_dir)
    return (dest_dir / "profile.json").is_file()


def _pack_archive(src_dir: Path, tmp_dir: Path) -> Path:
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        archive_path = tmp_dir / "profile.tar.zst"
        res = subprocess.run(
            ["tar", "--use-compress-program=zstd", "-cf", str(archive_path), "-C", str(src_dir), "."],
            capture_output=True,
            timeout=60,
            check=False,
        )
        if res.returncode == 0 and archive_path.is_file():
            return archive_path

    archive_path = tmp_dir / "profile.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tf:
        for item in sorted(src_dir.iterdir()):
            tf.add(item, arcname=item.name)
    return archive_path


def _hydrate_from_gcs(repo_name: str, profile_hash: str, profile_dir: Path) -> bool:
    with tempfile.TemporaryDirectory(prefix="cm-prof-dl-") as tmp_dir:
        tmp = Path(tmp_dir)
        candidates = ["profile.tar.zst", "profile.tar.gz"] if shutil.which("zstd") else ["profile.tar.gz"]
        for name in candidates:
            archive = tmp / name
            if gcs_helpers.download_repo_profile(repo_name, profile_hash, str(archive)):
                if _safe_extract_tar(archive, profile_dir):
                    return True
    return False


def _build_neutral_context(languages: list[str], file_count: int, is_monorepo: bool, loader_path: str | None) -> str:
    parts = [
        f"Repository scale: {file_count} files ({'monorepo' if is_monorepo else 'standard'}).",
    ]
    if languages:
        parts.append(f"Detected languages: {', '.join(languages)}.")
    if loader_path:
        parts.append(
            f"Node 24 TS loader is pre-staged at {loader_path}; run standalone TypeScript targets with "
            f"`node --import={loader_path} <script.ts>` (and CM_AUTO_STUB_MISSING=1 if workspace deps are absent)."
        )
    parts.append(
        "Use direct imports or lightweight reproduction scripts outside repository root; "
        "do not run repo-wide install or bundle commands."
    )
    return " ".join(parts)


def profile_workspace(
    workspace_path: str,
    repo_name: str | None = None,
    profile_root: str | None = None,
    use_gcs_cache: bool = True,
) -> dict:
    """Builds or hydrates a neutral runtime profile outside the git checkout for `workspace_path`."""
    ws = Path(workspace_path)
    threshold = int(os.getenv("CM_MONOREPO_FILE_THRESHOLD", str(_DEFAULT_MONOREPO_FILE_THRESHOLD)))
    file_count = count_workspace_files(workspace_path)
    is_monorepo = file_count >= threshold
    profile_hash = compute_profile_hash(workspace_path)

    slug = _safe_repo_slug(repo_name)
    profile_dir = _profile_base_dir(profile_root) / f"{slug}-{profile_hash[:12]}"
    profile_dir.mkdir(parents=True, exist_ok=True)
    meta_file = profile_dir / "profile.json"
    context_file = profile_dir / "context.txt"

    cache_hit = False
    if meta_file.is_file() and context_file.is_file():
        cache_hit = True
    elif use_gcs_cache and repo_name and os.getenv("MOCK_MODE") != "true":
        cache_hit = _hydrate_from_gcs(repo_name, profile_hash, profile_dir)

    if cache_hit and meta_file.is_file() and context_file.is_file():
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        extracted_loader = profile_dir / "node24-ts-loader.mjs"
        loader_path = str(extracted_loader) if extracted_loader.is_file() else meta.get("loader_path")
        context_summary = context_file.read_text(encoding="utf-8").strip()
        languages = meta.get("languages", [])
    else:
        languages = _detect_languages(ws) if ws.is_dir() else []
        loader_path: str | None = None
        if any(lang in languages for lang in ("typescript", "javascript")):
            loader_file = profile_dir / "node24-ts-loader.mjs"
            loader_file.write_text(NODE24_TS_LOADER_SOURCE, encoding="utf-8")
            loader_path = str(loader_file)

        context_summary = _build_neutral_context(languages, file_count, is_monorepo, loader_path)
        meta = {
            "repo_name": repo_name,
            "profile_hash": profile_hash,
            "file_count": file_count,
            "is_monorepo": is_monorepo,
            "languages": languages,
            "loader_path": loader_path,
        }
        meta_file.write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
        context_file.write_text(context_summary + "\n", encoding="utf-8")

        if use_gcs_cache and repo_name and os.getenv("MOCK_MODE") != "true":
            with tempfile.TemporaryDirectory(prefix="cm-prof-ul-") as tmp_dir:
                archive_path = _pack_archive(profile_dir, Path(tmp_dir))
                gcs_helpers.upload_repo_profile(repo_name, profile_hash, str(archive_path))

    _record_workspace_profile(workspace_path, str(profile_dir), profile_root=profile_root)
    return {
        "profile_hash": profile_hash,
        "file_count": file_count,
        "is_monorepo": is_monorepo,
        "profile_dir": str(profile_dir),
        "loader_path": loader_path,
        "context_summary": context_summary,
        "cache_hit": cache_hit,
        "languages": languages,
    }


def load_workspace_profile_context(workspace_path: str, profile_root: str | None = None) -> str:
    """Returns cached neutral profile guidance for `workspace_path`, or '' if unavailable."""
    resolved_ws = str(Path(workspace_path).resolve())
    profile_dir = _WORKSPACE_PROFILE_DIRS.get(resolved_ws)
    if not profile_dir:
        map_path = _workspace_map_path(profile_root)
        if map_path.is_file():
            try:
                mapping = json.loads(map_path.read_text(encoding="utf-8") or "{}")
                profile_dir = mapping.get(resolved_ws)
            except Exception:
                profile_dir = None
    if not profile_dir:
        return ""
    context_file = Path(profile_dir) / "context.txt"
    if not context_file.is_file():
        return ""
    try:
        return context_file.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _git_existing_paths(ws: Path, candidates: list[str]) -> set[str]:
    """Checks candidate paths against `HEAD` tree metadata without fetching promisor blobs."""
    if not candidates or not (ws / ".git").exists():
        return set()
    existing: set[str] = set()
    try:
        for i in range(0, len(candidates), 200):
            chunk = candidates[i : i + 200]
            res = subprocess.run(
                ["git", "ls-tree", "-z", "--name-only", "HEAD", "--", *chunk],
                cwd=ws,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if res.returncode != 0:
                return set()
            for raw_path in res.stdout.split(b"\x00"):
                if raw_path:
                    existing.add(raw_path.decode("utf-8", errors="surrogateescape"))
    except Exception as err:
        logger.debug(f"git ls-tree candidate lookup failed in {ws}: {err}")
        return set()
    return existing


def compute_sparse_paths(workspace_path: str, target_files: list[str]) -> list[str]:
    """Derives unique cone-mode directories containing target files and their nearest package roots."""
    ws = Path(workspace_path)
    pkg_markers = ("package.json", "pyproject.toml", "go.mod", "pom.xml", "Cargo.toml")
    dirs: set[str] = set()
    unresolved_parents: list[Path] = []
    for rel in target_files or ():
        clean = (rel or "").strip().lstrip("./")
        if not clean:
            continue
        parent = Path(clean).parent
        if parent == Path("."):
            continue
        dirs.add(parent.as_posix())
        # Include nearest enclosing package root so relative imports & manifests stay checked out.
        found_on_disk = False
        cur = parent
        while cur != Path("."):
            candidate_dir = ws / cur
            if candidate_dir.is_dir() and any((candidate_dir / m).is_file() for m in pkg_markers):
                dirs.add(cur.as_posix())
                found_on_disk = True
                break
            cur = cur.parent
        if not found_on_disk:
            unresolved_parents.append(parent)

    # On reused sparse or `--no-checkout` partial clones, target package roots may not be on disk yet.
    if unresolved_parents and (ws / ".git").exists():
        candidate_set: set[str] = set()
        for parent in unresolved_parents:
            cur = parent
            while cur != Path("."):
                cur_posix = cur.as_posix()
                for m in pkg_markers:
                    candidate_set.add(f"{cur_posix}/{m}")
                cur = cur.parent
        tracked = _git_existing_paths(ws, sorted(candidate_set))
        if tracked:
            for parent in unresolved_parents:
                cur = parent
                while cur != Path("."):
                    cur_posix = cur.as_posix()
                    if any(f"{cur_posix}/{m}" in tracked for m in pkg_markers):
                        dirs.add(cur_posix)
                        break
                    cur = cur.parent
    return sorted(dirs)
