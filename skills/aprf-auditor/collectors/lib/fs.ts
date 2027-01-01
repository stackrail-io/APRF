import { execFileSync } from "node:child_process";
import {
  existsSync,
  readdirSync,
  readFileSync,
  statSync,
  mkdirSync,
  writeFileSync,
} from "node:fs";
import { basename, join, relative, resolve, sep } from "node:path";

export function ensureDir(p: string): void {
  mkdirSync(p, { recursive: true });
}

export function writeJson(path: string, data: unknown): void {
  ensureDir(join(path, ".."));
  writeFileSync(path, JSON.stringify(data, null, 2) + "\n", "utf8");
}

export function tryGitCommit(cwd: string): string | undefined {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return undefined;
  }
}

export function ageDays(assessedAt: Date, lastModified?: Date): number | null {
  if (!lastModified) return null;
  const ms = assessedAt.getTime() - lastModified.getTime();
  return Math.max(0, Math.round((ms / 86400000) * 10) / 10);
}

export function redact(text: string, max = 200): string {
  let t = text
    .replace(/sk-[a-zA-Z0-9]{20,}/g, "sk-[REDACTED]")
    .replace(/AKIA[0-9A-Z]{16}/g, "AKIA[REDACTED]")
    .replace(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
      "[PRIVATE KEY REDACTED]",
    )
    .replace(
      /(?<![A-Za-z0-9])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9])/g,
      "[REDACTED_BLOB]",
    );
  t = t.replace(/\s+/g, " ").trim();
  return t.length <= max ? t : t.slice(0, max - 1) + "…";
}

/** Default filesystem walk cap (CLI `--max-files`). Raised so core packages stay in-scan. */
export const DEFAULT_MAX_FILES = 20_000;

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  "_next",
  ".turbo",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  "i18n",
  "locales",
  // Benchmark noise: locale packs, static assets, Next export. Also skips any
  // directory named static/ or out/ (including src/out). Prefer --max-files
  // over walking those trees. Do not skip examples/.
  "static",
  "out",
  // Prior audit output under the target must never count as repo evidence.
  "aprf-assessment",
]);

/** Shared path filter for collectors that post-filter walk results. */
export const SKIP_SCAN_DIR_RE =
  /(^|[/\\])(node_modules|\.git|dist|build|coverage|\.next|_next|\.turbo|\.venv|venv|__pycache__|vendor|i18n|locales|static|out|aprf-assessment|public[/\\]assets)([/\\]|$)/i;

/** Control-evidence ranking: walk these last, never skip (secrets/config live here). */
function isDeprioritizedDirName(name: string): boolean {
  const n = name.toLowerCase();
  return n === "examples" || n === "example";
}

export interface WalkMeta {
  truncated: boolean;
  scanned: number;
  cappedAt: number;
}

export interface SharedFileIndex {
  root: string;
  files: string[];
  meta: WalkMeta;
  content: Map<string, string | null>;
}

let lastMeta: WalkMeta = {
  truncated: false,
  scanned: 0,
  cappedAt: DEFAULT_MAX_FILES,
};

let sharedIndex: SharedFileIndex | null = null;

export function lastWalkMeta(): WalkMeta {
  return lastMeta;
}

export function setSharedFileIndex(index: SharedFileIndex | null): void {
  sharedIndex = index;
}

export function getSharedFileIndex(): SharedFileIndex | null {
  return sharedIndex;
}

export const INDEX_EXTENSIONS: readonly string[] = [
  ".py",
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".yml",
  ".yaml",
  ".json",
  ".toml",
  ".md",
  ".txt",
  ".sh",
  ".tf",
  ".hcl",
  ".rego",
  ".env",
  ".cfg",
  ".baseline",
  ".ipynb",
];

let truncSinceCap = false;

export function walkCap(maxFiles?: number): number {
  truncSinceCap = false;
  return maxFiles ?? DEFAULT_MAX_FILES;
}

/** True if any `walkFiles` call since the last `walkCap()` stopped at its cap. */
export function walkTruncatedSinceCap(): boolean {
  return truncSinceCap;
}

export const INCOMPLETE_WALK_NOTE =
  "Walk truncated before confirming no applicable surface — cannot N/A.";

export function absentSurfaceStatus(
  walkTruncated: boolean,
  notes: string[],
): "not_applicable" | "not_demonstrated" {
  if (walkTruncated) {
    notes.push(INCOMPLETE_WALK_NOTE);
    return "not_demonstrated";
  }
  return "not_applicable";
}

function indexCoversRequestedExtensions(exts?: string[]): boolean {
  if (!exts || exts.length === 0) return false;
  return exts.every((ext) => INDEX_EXTENSIONS.includes(ext));
}

export function isSkippedScanRelPath(relPath: string): boolean {
  return SKIP_SCAN_DIR_RE.test(relPath);
}

const CONTROL_EVIDENCE_DIR_RE =
  /(^|[/\\])(docs|documentation|examples|example)([/\\]|$)/i;
/** Docusaurus / static-site blog trees (not a product `blog/` app). */
const SITE_BLOG_RE = /(^|[/\\])site[/\\]blog([/\\]|$)/i;
const CONTROL_EVIDENCE_BASENAME_RE =
  /(^|[/\\])(README|AGENTS|CODE_OF_CONDUCT|CONTRIBUTING|CHANGELOG|SECURITY)(\.(md|markdown|rst|txt|adoc))?$/i;
const SKILL_MD_RE = /(^|[/\\])SKILL\.md$/i;
/** Cursor / product plugin skill trees (plugins/<name>/skills/.../references). */
const PLUGIN_SKILL_TREE_RE =
  /(^|[/\\])plugins[/\\][^/\\]+[/\\]skills([/\\]|$)/i;
const TEMPLATE_DIR_RE = /(^|[/\\])templates([/\\]|$)/i;
const GITHUB_WORKFLOWS_RE = /(^|[/\\])\.github[/\\]workflows([/\\]|$)/i;
const GITHUB_DIR_RE = /(^|[/\\])\.github([/\\]|$)/i;

export type ControlEvidenceSkipOpts = {
  /** CI collectors may treat `.github/workflows` as evidence. Default: skip. */
  allowGithubWorkflows?: boolean;
};

/**
 * Paths that must not count as *control* evidence (docs, examples, site/blog,
 * nested README/AGENTS/CHANGELOG documentation filenames, plugin SKILL.md and
 * plugin skill trees, `.github`). Still walked
 * for secrets — do not add these to SKIP_DIRS. Nested template READMEs
 * still count (platform scaffolding). CI collectors should pass
 * `{ allowGithubWorkflows: true }` or use
 * `isSkippedControlEvidenceRelPathAllowingGithubWorkflows`.
 */
export function isSkippedControlEvidenceRelPath(
  relPath: string,
  opts?: ControlEvidenceSkipOpts,
): boolean {
  if (isSkippedScanRelPath(relPath)) return true;
  const n = relPath.replace(/\\/g, "/");
  if (CONTROL_EVIDENCE_DIR_RE.test(n) || SITE_BLOG_RE.test(n)) return true;
  if (SKILL_MD_RE.test(n) || PLUGIN_SKILL_TREE_RE.test(n)) return true;
  if (CONTROL_EVIDENCE_BASENAME_RE.test(n) && !TEMPLATE_DIR_RE.test(n)) {
    return true;
  }
  if (GITHUB_DIR_RE.test(n)) {
    if (opts?.allowGithubWorkflows && GITHUB_WORKFLOWS_RE.test(n)) {
      return false;
    }
    return true;
  }
  return false;
}

/** Skip docs/examples/README noise but keep `.github/workflows` as evidence. */
export function isSkippedControlEvidenceRelPathAllowingGithubWorkflows(
  relPath: string,
): boolean {
  return isSkippedControlEvidenceRelPath(relPath, {
    allowGithubWorkflows: true,
  });
}

export function isPluginSkillTreeRelPath(relPath: string): boolean {
  return PLUGIN_SKILL_TREE_RE.test(relPath.replace(/\\/g, "/"));
}

export function isGithubWorkflowsRelPath(relPath: string): boolean {
  return GITHUB_WORKFLOWS_RE.test(relPath.replace(/\\/g, "/"));
}

/** Absolute dirs pruned for the current collect run (e.g. --out under --target). */
let walkSkipAbsoluteDirs: string[] = [];

export function setWalkSkipAbsoluteDirs(dirs: string[]): void {
  walkSkipAbsoluteDirs = dirs
    .map((d) => resolve(d))
    .filter((d) => d.length > 0);
}

export function clearWalkSkipAbsoluteDirs(): void {
  walkSkipAbsoluteDirs = [];
}

function isUnderSkipAbsoluteDir(absPath: string): boolean {
  if (!walkSkipAbsoluteDirs.length) return false;
  const p = resolve(absPath);
  for (const skip of walkSkipAbsoluteDirs) {
    if (p === skip || p.startsWith(skip + sep)) return true;
  }
  return false;
}

/**
 * When --out lives inside --target (as a subdirectory), prune that tree from
 * repo evidence walks. No-op when outDir is outside the target, or when outDir
 * equals the target (callers should reject that configuration — skipping the
 * target root would suppress all evidence).
 */
export function configureWalkSkipForCollect(
  targetPath: string,
  outputDir: string,
): void {
  const target = resolve(targetPath);
  const out = resolve(outputDir);
  if (out !== target && out.startsWith(target + sep)) {
    setWalkSkipAbsoluteDirs([out]);
  } else {
    clearWalkSkipAbsoluteDirs();
  }
}

/**
 * Default repo walk for hybrid collectors: source + config + light docs.
 * Prefer this over per-collector copies of the same list.
 */
export const SCAN_EXTENSIONS: readonly string[] = [
  ".py",
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".yml",
  ".yaml",
  ".json",
  ".toml",
  ".md",
  ".txt",
];

/** Docs / policy / catalog surfaces (ops, continuity, playbooks). */
export const SCAN_EXTENSIONS_DOCS: readonly string[] = [
  ".md",
  ".txt",
  ".yml",
  ".yaml",
  ".json",
  ".ts",
  ".py",
];

/** CI / IaC-oriented walks (collect-refs default). */
export const SCAN_EXTENSIONS_INFRA: readonly string[] = [
  ...SCAN_EXTENSIONS,
  ".sh",
  ".tf",
  ".rego",
];

export function walkFiles(
  root: string,
  opts: {
    maxFiles?: number;
    extensions?: string[];
    /** Extra absolute directory trees to prune for this call only. */
    skipAbsoluteDirs?: string[];
    /** Skip the shared audit index (imports walks, tests). */
    skipIndex?: boolean;
  } = {},
): string[] {
  const max = opts.maxFiles ?? DEFAULT_MAX_FILES;
  const exts = opts.extensions;
  const out: string[] = [];
  const callSkips = (opts.skipAbsoluteDirs ?? []).map((d) => resolve(d));
  const absRoot = resolve(root);

  if (
    !opts.skipIndex &&
    sharedIndex &&
    absRoot === sharedIndex.root &&
    !sharedIndex.meta.truncated &&
    indexCoversRequestedExtensions(exts)
  ) {
    const filtered = sharedIndex.files.filter((p) => {
      if (exts && !exts.some((x) => p.endsWith(x))) return false;
      if (isUnderSkipAbsoluteDir(p)) return false;
      if (callSkips.some((skip) => p === skip || p.startsWith(skip + sep))) {
        return false;
      }
      return true;
    });
    const sliced = filtered.slice(0, max);
    lastMeta = {
      truncated: filtered.length > max,
      scanned: sliced.length,
      cappedAt: max,
    };
    truncSinceCap = truncSinceCap || lastMeta.truncated;
    return sliced;
  }

  const shouldSkipDir = (
    absDir: string,
    name: string,
    parentDir: string,
  ): boolean => {
    const lower = name.toLowerCase();
    if (SKIP_DIRS.has(lower)) return true;
    if (lower === "assets" && basename(parentDir).toLowerCase() === "public") {
      return true;
    }
    if (isUnderSkipAbsoluteDir(absDir)) return true;
    for (const skip of callSkips) {
      if (absDir === skip || absDir.startsWith(skip + sep)) return true;
    }
    return false;
  };

  const fileMatches = (p: string, name: string): boolean => {
    if (exts && !exts.some((x) => name.endsWith(x))) return false;
    if (isUnderSkipAbsoluteDir(p)) return false;
    if (callSkips.some((skip) => p === skip || p.startsWith(skip + sep))) {
      return false;
    }
    return true;
  };

  const pendingHasMatchingFile = (dirs: string[]): boolean => {
    const pending = [...dirs];
    const seen = new Set<string>();
    while (pending.length) {
      const d = pending.shift()!;
      if (seen.has(d)) continue;
      seen.add(d);
      let entries;
      try {
        entries = readdirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of entries) {
        const name = e.name;
        if (
          name.startsWith(".") &&
          name !== ".github" &&
          name !== ".env.example"
        ) {
          if (e.isDirectory() && name !== ".github") continue;
        }
        const p = join(d, name);
        if (e.isDirectory()) {
          if (shouldSkipDir(resolve(p), name, d)) continue;
          pending.push(p);
        } else if (e.isFile() && fileMatches(p, name)) {
          return true;
        }
      }
    }
    return false;
  };

  const queue: string[] = [root];
  let truncated = false;
  while (queue.length) {
    if (out.length >= max) {
      truncated = truncated || pendingHasMatchingFile(queue);
      break;
    }
    const dir = queue.shift()!;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    const nextDirs: string[] = [];
    const delayedDirs: string[] = [];
    for (const e of entries) {
      const name = e.name;
      if (
        name.startsWith(".") &&
        name !== ".github" &&
        name !== ".env.example"
      ) {
        if (e.isDirectory() && name !== ".github") continue;
      }
      const p = join(dir, name);
      if (e.isDirectory()) {
        if (shouldSkipDir(resolve(p), name, dir)) continue;
        if (isDeprioritizedDirName(name)) delayedDirs.push(p);
        else nextDirs.push(p);
      } else if (e.isFile()) {
        if (!fileMatches(p, name)) continue;
        if (out.length >= max) {
          truncated = true;
          continue;
        }
        out.push(p);
      }
    }
    if (out.length >= max) {
      truncated =
        truncated ||
        pendingHasMatchingFile([...nextDirs, ...delayedDirs, ...queue]);
      break;
    }
    queue.push(...nextDirs, ...delayedDirs);
  }
  lastMeta = { truncated, scanned: out.length, cappedAt: max };
  truncSinceCap = truncSinceCap || lastMeta.truncated;
  return out.sort((a, b) => a.localeCompare(b));
}

export function buildSharedFileIndex(
  root: string,
  maxFiles: number,
): SharedFileIndex {
  const files = walkFiles(root, {
    maxFiles,
    skipIndex: true,
    extensions: [...INDEX_EXTENSIONS],
  });
  const index: SharedFileIndex = {
    root: resolve(root),
    files,
    meta: { ...lastWalkMeta() },
    content: new Map(),
  };
  sharedIndex = index;
  return index;
}

export function rel(root: string, file: string): string {
  return relative(root, file).split(sep).join("/");
}

const CONTENT_CACHE_MAX_ENTRIES = 512;
const CONTENT_CACHE_MAX_BYTES = 100_000;

export function readText(file: string, maxBytes = 256_000): string | null {
  const cached = sharedIndex?.content.get(file);
  if (cached !== undefined) {
    if (cached === null) return null;
    const complete = cached.length < CONTENT_CACHE_MAX_BYTES;
    if (complete || cached.length >= maxBytes) {
      return cached.length > maxBytes ? cached.slice(0, maxBytes) : cached;
    }
  }
  const readCap = Math.max(maxBytes, CONTENT_CACHE_MAX_BYTES);
  let result: string | null = null;
  try {
    const st = statSync(file);
    if (st.size > readCap) {
      result = readFileSync(file, { encoding: "utf8" }).slice(0, readCap);
    } else {
      result = readFileSync(file, "utf8");
    }
  } catch {
    result = null;
  }
  if (sharedIndex && sharedIndex.content.size < CONTENT_CACHE_MAX_ENTRIES) {
    const stored =
      result === null ? null : result.slice(0, CONTENT_CACHE_MAX_BYTES);
    sharedIndex.content.set(file, stored);
  }
  if (result === null) return null;
  return result.length > maxBytes ? result.slice(0, maxBytes) : result;
}

export function mtimeIso(file: string): string | undefined {
  try {
    return statSync(file).mtime.toISOString();
  } catch {
    return undefined;
  }
}

export function mtimeDate(file: string): Date | undefined {
  try {
    return statSync(file).mtime;
  } catch {
    return undefined;
  }
}

export function importsDir(outputDir: string, pluginId: string): string {
  return join(outputDir, "imports", pluginId);
}

export function listImportFiles(outputDir: string, pluginId: string): string[] {
  const dir = importsDir(outputDir, pluginId);
  if (!existsSync(dir)) return [];
  // Import ingest intentionally reads under outDir; clear global skip for this walk.
  const prev = walkSkipAbsoluteDirs;
  walkSkipAbsoluteDirs = [];
  try {
    return walkFiles(dir, { maxFiles: 500 });
  } finally {
    walkSkipAbsoluteDirs = prev;
  }
}

export function projectName(targetPath: string): string {
  return basename(resolve(targetPath));
}

export function matchAny(path: string, needles: string[]): boolean {
  const p = path.toLowerCase();
  return needles.some((n) => p.includes(n.toLowerCase()));
}
