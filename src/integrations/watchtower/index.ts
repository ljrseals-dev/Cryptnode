import { createHash, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { lstat, mkdtemp, readdir, realpath, rm } from "node:fs/promises";
import { resolve, join, relative, sep, isAbsolute } from "node:path";
import { enforceAdapterAuthorization } from "../../authorization/adapter-gate.js";
import type { AuthorizationRequest } from "../../authorization/types.js";

export const WATCHTOWER_REPOSITORY = "ljrseals-dev/watchtower-pattern";
export const WATCHTOWER_PIN = "057289c1d75f5ed2cfd94124aecc8fcb98eee8b5";
export const WATCHTOWER_VERSION = "1.0.3";

export type WatchtowerMode =
  | "files" | "input" | "auth-log" | "mcp-log"
  | "music-tree" | "clap-tree" | "audio-tree" | "audio-call-log";

export interface WatchtowerScanRequest {
  checkoutPath: string;
  targetPath: string;
  allowedRoots: string[];
  /** Existing, explicitly approved directory for adapter-owned temporary state. */
  workspaceRoot: string;
  /** Host-supplied authorization assertion; see adapter-gate trust limitation. */
  authorization: AuthorizationRequest;
  mode: WatchtowerMode;
  pythonExecutable?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
}

export interface WatchtowerSignal {
  kind: string;
  pathOrSource: string;
  detail: string;
  weight: number;
  raw: Record<string, unknown>;
}

export interface WatchtowerFinding {
  id: number;
  score: number;
  tier: string;
  guidance: string;
  signals: WatchtowerSignal[];
  status: string;
  createdAt: string;
  surface: string;
  tool: string | null;
  ruleId: string | null;
  mcpSessionId: string | null;
}

export interface WatchtowerScanResult {
  adapter: "watchtower-pattern";
  repository: typeof WATCHTOWER_REPOSITORY;
  producerVersion: typeof WATCHTOWER_VERSION;
  producerCommit: typeof WATCHTOWER_PIN;
  executionId: string;
  advisoryOnly: true;
  status: "completed" | "error" | "timeout" | "output_limit" | "pin_mismatch";
  exitCode: number | null;
  startedAt: string;
  finishedAt: string;
  inputPath: string;
  inputDescriptorHash: string;
  rawOutput: string;
  outputHash: string;
  findings: WatchtowerFinding[];
  stderr: string;
  limitations: string[];
}

const LIMITATIONS = [
  "Watchtower findings are heuristic advisory signals, not proof of compromise.",
  "A successful process exit does not prove the scanned asset is safe.",
  "Scores and tiers are preserved as producer claims and are not Cryptnode-verified severity.",
  "The input descriptor hash identifies the requested mode and path; it is not a digest of the target bytes.",
  "The adapter does not itself enforce OS-level network isolation, filesystem sandboxing, or CPU/memory quotas.",
  "Filesystem scope preflight rejects symlinks and bounds traversal, but cannot eliminate races with a concurrently modified target; use an immutable snapshot or OS sandbox.",
  "The Watchtower checkout must be an exact, clean checkout of the pinned commit."
] as const;


const MAX_SCOPE_FILES = 10_000;
const MAX_SCOPE_BYTES = 512 * 1024 * 1024;
const MAX_SCOPE_DEPTH = 32;

export function isPathWithinRoot(root: string, target: string): boolean {
  const rel = relative(resolve(root), resolve(target));
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

async function validateTargetScope(targetPath: string, allowedRoots: string[], mode: WatchtowerMode): Promise<string> {
  if (!Array.isArray(allowedRoots) || allowedRoots.length === 0 || allowedRoots.some(root => typeof root !== "string" || !root.trim())) {
    throw new Error("At least one explicit allowedRoots entry is required");
  }
  const originalInfo = await lstat(targetPath);
  if (originalInfo.isSymbolicLink()) throw new Error("Symbolic-link targets are not accepted");
  const target = await realpath(targetPath);
  const canonicalRoots = await Promise.all(allowedRoots.map(async root => {
    const canonical = await realpath(root);
    const info = await lstat(canonical);
    if (!info.isDirectory()) throw new Error("Every allowed root must resolve to a directory");
    return canonical;
  }));
  if (!canonicalRoots.some(root => isPathWithinRoot(root, target))) {
    throw new Error("Target is outside the explicitly authorized roots");
  }

  const info = await lstat(target);
  if (mode === "music-tree" || mode === "clap-tree") {
    if (!info.isDirectory()) throw new Error(`${mode} requires a directory target`);
  } else if (["input", "auth-log", "mcp-log", "audio-call-log"].includes(mode)) {
    if (!info.isFile()) throw new Error(`${mode} requires a regular file target`);
  } else if (!info.isFile() && !info.isDirectory()) {
    throw new Error("Target must be a regular file or directory");
  }

  let fileCount = 0;
  let totalBytes = 0;
  const visit = async (path: string, depth: number): Promise<void> => {
    if (depth > MAX_SCOPE_DEPTH) throw new Error("Target exceeds maximum directory depth");
    const item = await lstat(path);
    if (item.isSymbolicLink()) throw new Error("Symbolic links inside scan scope are not accepted");
    if (item.isFile()) {
      fileCount += 1;
      totalBytes += item.size;
      if (fileCount > MAX_SCOPE_FILES) throw new Error("Target exceeds maximum file count");
      if (totalBytes > MAX_SCOPE_BYTES) throw new Error("Target exceeds maximum aggregate byte budget");
      return;
    }
    if (!item.isDirectory()) throw new Error("Special filesystem objects are not accepted in scan scope");
    const children = await readdir(path);
    for (const child of children) await visit(join(path, child), depth + 1);
  };
  await visit(target, 0);
  return target;
}

export function buildWatchtowerArgs(mode: WatchtowerMode, targetPath: string, databasePath: string): string[] {
  if (!targetPath.trim()) throw new Error("targetPath is required");
  if (!databasePath.trim()) throw new Error("databasePath is required");
  const target = resolve(targetPath);
  const database = resolve(databasePath);
  const prefix = ["harness.py", "--db", database, "scan"];
  switch (mode) {
    case "files": return [...prefix, target];
    case "input": return [...prefix, "--input", target];
    case "auth-log": return [...prefix, "--auth-log", target];
    case "mcp-log": return [...prefix, "--mcp-log", target];
    case "music-tree": return [...prefix, "--music-scan-dir", target];
    case "clap-tree": return [...prefix, "--clap-scan-dir", target];
    case "audio-tree": return [...prefix, "--audio-scan-dir", target];
    case "audio-call-log": return [...prefix, "--audio-call-log", target];
    default: {
      const exhaustive: never = mode;
      throw new Error(`Unsupported Watchtower mode: ${String(exhaustive)}`);
    }
  }
}

export function parseWatchtowerFindings(serialized: string): WatchtowerFinding[] {
  const value: unknown = JSON.parse(serialized);
  if (!Array.isArray(value)) throw new Error("Watchtower findings payload must be an array");
  return value.map((entry: unknown, index: number) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) throw new Error(`Invalid finding at index ${index}`);
    const row = entry as Record<string, unknown>;
    if (!Number.isSafeInteger(row.id) || typeof row.score !== "number" ||
        typeof row.tier !== "string" || typeof row.guidance !== "string" ||
        typeof row.status !== "string" || typeof row.created_at !== "string" ||
        typeof row.surface !== "string" || !Array.isArray(row.signals)) {
      throw new Error(`Finding schema mismatch at index ${index}`);
    }
    const signals = row.signals.map((signal: unknown, signalIndex: number): WatchtowerSignal => {
      if (!signal || typeof signal !== "object" || Array.isArray(signal)) throw new Error(`Invalid signal ${signalIndex} in finding ${index}`);
      const item = signal as Record<string, unknown>;
      if (typeof item.kind !== "string" || typeof item.path_or_source !== "string" ||
          typeof item.detail !== "string" || typeof item.weight !== "number" ||
          !item.raw || typeof item.raw !== "object" || Array.isArray(item.raw)) {
        throw new Error(`Signal schema mismatch at finding ${index}, signal ${signalIndex}`);
      }
      return { kind: item.kind, pathOrSource: item.path_or_source, detail: item.detail,
        weight: item.weight, raw: item.raw as Record<string, unknown> };
    });
    return {
      id: row.id as number, score: row.score, tier: row.tier, guidance: row.guidance,
      signals, status: row.status, createdAt: row.created_at, surface: row.surface,
      tool: typeof row.tool === "string" ? row.tool : null,
      ruleId: typeof row.rule_id === "string" ? row.rule_id : null,
      mcpSessionId: typeof row.mcp_session_id === "string" ? row.mcp_session_id : null
    };
  });
}

function run(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv, timeoutMs: number, maxOutputBytes: number): Promise<{ code: number | null; stdout: string; stderr: string; status: "completed" | "error" | "timeout" | "output_limit" }> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { cwd, env, shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let bytes = 0;
    let settled = false;
    let status: "completed" | "error" | "timeout" | "output_limit" = "completed";
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise({ code, stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8"), status });
    };
    const timer = setTimeout(() => { status = "timeout"; child.kill("SIGKILL"); }, timeoutMs);
    const collect = (bucket: Buffer[]) => (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > maxOutputBytes) { status = "output_limit"; child.kill("SIGKILL"); return; }
      bucket.push(chunk);
    };
    child.stdout.on("data", collect(stdout));
    child.stderr.on("data", collect(stderr));
    child.on("error", (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", (code) => finish(code));
  });
}

const EXPORT_FINDINGS = [
  "import json, sqlite3, sys",
  "db = sqlite3.connect(sys.argv[1])",
  "db.row_factory = sqlite3.Row",
  "rows = db.execute('SELECT id, score, tier, guidance, signals, status, created_at, surface, tool, rule_id, mcp_session_id FROM findings ORDER BY id').fetchall()",
  "out = []",
  "for row in rows:",
  "    item = dict(row)",
  "    item['signals'] = json.loads(item['signals'])",
  "    out.append(item)",
  "print(json.dumps(out, separators=(',', ':'), ensure_ascii=False))",
  "db.close()"
].join("\n");

export async function runWatchtowerScan(request: WatchtowerScanRequest): Promise<WatchtowerScanResult> {
  if (!request.checkoutPath.trim()) throw new Error("checkoutPath is required");
  const timeoutMs = request.timeoutMs ?? 60_000;
  const maxOutputBytes = request.maxOutputBytes ?? 2 * 1024 * 1024;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 10 * 60_000) throw new Error("timeoutMs must be between 1 and 600000");
  if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1024 || maxOutputBytes > 16 * 1024 * 1024) throw new Error("maxOutputBytes must be between 1024 and 16777216");

  const checkout = await realpath(resolve(request.checkoutPath));
  const target = await validateTargetScope(request.targetPath, request.allowedRoots, request.mode);
  const workspaceRoot = await realpath(request.workspaceRoot);
  if (!(await lstat(workspaceRoot)).isDirectory()) throw new Error("workspaceRoot must be an existing directory");
  const canonicalRoots = await Promise.all(request.allowedRoots.map(root => realpath(root)));
  if (!canonicalRoots.some(root => isPathWithinRoot(root, workspaceRoot))) {
    throw new Error("workspaceRoot is outside explicitly authorized roots");
  }
  enforceAdapterAuthorization(request.authorization, {
    operation: "watchtower.scan",
    targetAsset: `watchtower:${request.mode}:${target}`,
    requestedPaths: [checkout, target, workspaceRoot],
    allowedRoots: canonicalRoots,
  });
  const startedAt = new Date().toISOString();
  const executionId = randomUUID();
  const inputDescriptorHash = createHash("sha256").update(JSON.stringify({ mode: request.mode, target })).digest("hex");
  const tempHome = await mkdtemp(join(workspaceRoot, "cryptnode-watchtower-XXXXXX"));
  const databasePath = join(tempHome, "watchtower.db");
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH || process.env.Path || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", HOME: tempHome, USERPROFILE: tempHome, TMPDIR: tempHome, TMP: tempHome, TEMP: tempHome, SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR, PYTHONDONTWRITEBYTECODE: "1", PYTHONNOUSERSITE: "1" };
  let status: WatchtowerScanResult["status"] = "error";
  let exitCode: number | null = null;
  let rawOutput = "";
  let stderr = "";
  let findings: WatchtowerFinding[] = [];
  try {
    const git = await run("git", ["rev-parse", "HEAD"], checkout, env, 10_000, 16_384);
    if (git.status !== "completed" || git.code !== 0 || git.stdout.trim() !== WATCHTOWER_PIN) {
      status = "pin_mismatch";
      stderr = "Watchtower checkout does not match the required pinned commit.";
    } else {
      const dirty = await run("git", ["status", "--porcelain"], checkout, env, 10_000, 16_384);
      if (dirty.status !== "completed" || dirty.code !== 0 || dirty.stdout.trim().length > 0) {
        status = "pin_mismatch";
        stderr = "Watchtower checkout is dirty or its Git status could not be verified.";
      } else {
        const args = buildWatchtowerArgs(request.mode, target, databasePath);
        const result = await run(request.pythonExecutable ?? "python3", args, checkout, env, timeoutMs, maxOutputBytes);
        exitCode = result.code;
        rawOutput = result.stdout;
        stderr = result.stderr;
        status = result.status === "completed" && result.code === 0 ? "completed" : result.status;
        if (result.status === "completed" && result.code !== 0) status = "error";
        if (status === "completed") {
          const exported = await run(request.pythonExecutable ?? "python3", ["-c", EXPORT_FINDINGS, databasePath], checkout, env, 10_000, maxOutputBytes);
          if (exported.status !== "completed" || exported.code !== 0) {
            status = exported.status === "completed" ? "error" : exported.status;
            stderr = [stderr, exported.stderr || "Could not export Watchtower SQLite findings."].filter(Boolean).join("\n");
          } else {
            findings = parseWatchtowerFindings(exported.stdout);
          }
        }
      }
    }
  } catch (error) {
    status = "error";
    stderr = error instanceof Error ? error.message : "Watchtower process or result parsing failed.";
  } finally {
    await rm(tempHome, { recursive: true, force: true });
  }
  const finishedAt = new Date().toISOString();
  return {
    adapter: "watchtower-pattern", repository: WATCHTOWER_REPOSITORY,
    producerVersion: WATCHTOWER_VERSION, producerCommit: WATCHTOWER_PIN,
    executionId, advisoryOnly: true, status, exitCode, startedAt, finishedAt,
    inputPath: target, inputDescriptorHash, rawOutput,
    outputHash: createHash("sha256").update(rawOutput).digest("hex"),
    findings, stderr, limitations: [...LIMITATIONS]
  };
}

export async function verifyWatchtowerCheckout(checkoutPath: string): Promise<boolean> {
  const checkout = resolve(checkoutPath);
  const result = await run("git", ["rev-parse", "HEAD"], checkout, process.env, 10_000, 16_384);
  if (result.status !== "completed" || result.code !== 0 || result.stdout.trim() !== WATCHTOWER_PIN) return false;
  const dirty = await run("git", ["status", "--porcelain"], checkout, process.env, 10_000, 16_384);
  return dirty.status === "completed" && dirty.code === 0 && dirty.stdout.trim().length === 0;
}
