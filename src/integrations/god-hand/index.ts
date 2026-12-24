import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { lstat, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { enforceAdapterAuthorization } from "../../authorization/adapter-gate.js";
import type { AuthorizationRequest } from "../../authorization/types.js";

export const GOD_HAND_REPOSITORY = "ljrseals-dev/God-Hand";
export const GOD_HAND_PIN = "d6e97b49d0d0614504786aa172e3703694b6af9d";

export interface GodHandReplayRequest {
  checkoutPath: string;
  configRoot: string;
  replayFile: string;
  forensicsPath: string;
  allowedRoots: string[];
  /** Existing, explicitly approved directory for adapter-owned temporary state. */
  workspaceRoot: string;
  /** Host-supplied authorization assertion; see adapter-gate trust limitation. */
  authorization: AuthorizationRequest;
  pythonExecutable?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
}

export interface GodHandReplayResult {
  adapter: "god-hand";
  repository: typeof GOD_HAND_REPOSITORY;
  producerCommit: typeof GOD_HAND_PIN;
  mode: "monitor";
  source: "replay";
  status: "completed" | "error" | "timeout" | "output_limit" | "pin_mismatch";
  exitCode: number | null;
  startedAt: string;
  finishedAt: string;
  stdout: string;
  stderr: string;
  forensicsPath: string;
  forensicsHash: string | null;
  verification: "chain_intact" | "chain_invalid" | "not_available";
  advisoryOnly: true;
  limitations: string[];
}

const LIMITATIONS = [
  "Cryptnode invokes God Hand only in monitor mode against a caller-supplied replay file; this adapter does not start live eBPF telemetry.",
  "No containment backend is enabled. No guest is frozen, throttled, revoked, or terminated by this integration.",
  "The pinned God Hand eBPF program is a reference and has not been validated against the deployment host kernel.",
  "The adapter is not an OS sandbox; run it as an unprivileged account in an isolated worker with resource and filesystem limits.",
  "Forensic hash chaining detects modifications relative to the recorded chain; it is not a digital signature or proof of truth."
] as const;

export function isGodHandPathWithinRoot(root: string, target: string): boolean {
  const rel = relative(resolve(root), resolve(target));
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

export function buildGodHandReplayArgs(configRoot: string, replayFile: string, forensicsPath: string): string[] {
  if (![configRoot, replayFile, forensicsPath].every(value => typeof value === "string" && value.trim())) {
    throw new Error("configRoot, replayFile, and forensicsPath are required");
  }
  return [
    "-m", "god_hand.cli", "run",
    "--config-root", resolve(configRoot),
    "--workload", "research_nested",
    "--source", "replay",
    "--replay-file", resolve(replayFile),
    "--mode", "monitor",
    "--forensics", resolve(forensicsPath)
  ];
}

function execute(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv, timeoutMs: number, maxOutputBytes: number): Promise<{ code: number | null; stdout: string; stderr: string; status: "completed" | "error" | "timeout" | "output_limit" }> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { cwd, env, shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    let bytes = 0, settled = false;
    let status: "completed" | "error" | "timeout" | "output_limit" = "completed";
    const timer = setTimeout(() => { status = "timeout"; child.kill("SIGKILL"); }, timeoutMs);
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise({ code, stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8"), status });
    };
    const collect = (bucket: Buffer[]) => (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > maxOutputBytes) { status = "output_limit"; child.kill("SIGKILL"); return; }
      bucket.push(chunk);
    };
    child.stdout.on("data", collect(stdout));
    child.stderr.on("data", collect(stderr));
    child.on("error", error => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", finish);
  });
}

async function checkAllowedPath(path: string, roots: string[], expected: "file" | "directory"): Promise<string> {
  const info = await lstat(path);
  if (info.isSymbolicLink()) throw new Error("Symlink paths are not accepted");
  const canonical = await realpath(path);
  const stat = await lstat(canonical);
  if (expected === "file" ? !stat.isFile() : !stat.isDirectory()) throw new Error(`Expected a regular ${expected}`);
  const allowed = await Promise.all(roots.map(async root => {
    const rootInfo = await lstat(root);
    if (rootInfo.isSymbolicLink()) throw new Error("Symlink allowed roots are not accepted");
    const realRoot = await realpath(root);
    if (!(await lstat(realRoot)).isDirectory()) throw new Error("Every allowed root must be a directory");
    return realRoot;
  }));
  if (!allowed.some(root => isGodHandPathWithinRoot(root, canonical))) throw new Error("Path is outside explicitly authorized roots");
  return canonical;
}

export async function verifyGodHandCheckout(checkoutPath: string, pythonExecutable = "python3"): Promise<boolean> {
  const checkout = resolve(checkoutPath);
  const env = { ...process.env, PYTHONDONTWRITEBYTECODE: "1", PYTHONNOUSERSITE: "1" };
  const rev = await execute("git", ["rev-parse", "HEAD"], checkout, env, 10_000, 16_384);
  if (rev.status !== "completed" || rev.code !== 0 || rev.stdout.trim() !== GOD_HAND_PIN) return false;
  const dirty = await execute("git", ["status", "--porcelain"], checkout, env, 10_000, 16_384);
  if (dirty.status !== "completed" || dirty.code !== 0 || dirty.stdout.trim()) return false;
  const probe = await execute(pythonExecutable, ["-c", "import god_hand; print('god_hand_import_ok')"], checkout, env, 10_000, 16_384);
  return probe.status === "completed" && probe.code === 0 && probe.stdout.includes("god_hand_import_ok");
}

export async function runGodHandReplay(request: GodHandReplayRequest): Promise<GodHandReplayResult> {
  if (!request.checkoutPath.trim()) throw new Error("checkoutPath is required");
  if (!Array.isArray(request.allowedRoots) || request.allowedRoots.length === 0) throw new Error("At least one allowedRoots entry is required");
  const timeoutMs = request.timeoutMs ?? 60_000;
  const maxOutputBytes = request.maxOutputBytes ?? 1024 * 1024;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600_000) throw new Error("timeoutMs must be between 1 and 600000");
  if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1024 || maxOutputBytes > 8 * 1024 * 1024) throw new Error("maxOutputBytes must be between 1024 and 8388608");
  const python = request.pythonExecutable ?? process.env.PYTHON ?? "python3";
  const checkout = await realpath(resolve(request.checkoutPath));
  const startedAt = new Date().toISOString();
  let forensicsPath = resolve(request.forensicsPath);
  const configRoot = await checkAllowedPath(request.configRoot, request.allowedRoots, "directory");
  const replayFile = await checkAllowedPath(request.replayFile, request.allowedRoots, "file");
  const outputParent = await checkAllowedPath(resolve(forensicsPath, ".."), request.allowedRoots, "directory");
  forensicsPath = join(outputParent, forensicsPath.split(/[\\/]/).pop() || "forensics.jsonl");
  try { await lstat(forensicsPath); throw new Error("forensicsPath must be a new file for each replay"); }
  catch (error) { if (error instanceof Error && error.message.includes("must be a new file")) throw error; if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  const workspaceRoot = await checkAllowedPath(request.workspaceRoot, request.allowedRoots, "directory");
  const canonicalRoots = await Promise.all(request.allowedRoots.map(async root => {
    if ((await lstat(root)).isSymbolicLink()) throw new Error("Symlink allowed roots are not accepted");
    return realpath(root);
  }));
  enforceAdapterAuthorization(request.authorization, {
    operation: "god-hand.replay.monitor",
    targetAsset: `god-hand:monitor-replay:${replayFile}`,
    requestedPaths: [checkout, configRoot, replayFile, outputParent, forensicsPath, workspaceRoot],
    allowedRoots: canonicalRoots,
  });
  const tempHome = await mkdtemp(join(workspaceRoot, "cryptnode-godhand-XXXXXX"));
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    HOME: tempHome, TMPDIR: tempHome, TMP: tempHome, TEMP: tempHome,
    PYTHONDONTWRITEBYTECODE: "1", PYTHONNOUSERSITE: "1"
  };
  let status: GodHandReplayResult["status"] = "error";
  let exitCode: number | null = null, stdout = "", stderr = "", forensicsHash: string | null = null;
  let verification: GodHandReplayResult["verification"] = "not_available";
  try {
    const rev = await execute("git", ["rev-parse", "HEAD"], checkout, env, 10_000, 16_384);
    const dirty = rev.code === 0 ? await execute("git", ["status", "--porcelain"], checkout, env, 10_000, 16_384) : null;
    if (rev.status !== "completed" || rev.code !== 0 || rev.stdout.trim() !== GOD_HAND_PIN ||
        !dirty || dirty.status !== "completed" || dirty.code !== 0 || dirty.stdout.trim()) {
      status = "pin_mismatch";
      stderr = "God Hand checkout is not the exact required clean revision.";
    } else {
      const result = await execute(python, buildGodHandReplayArgs(configRoot, replayFile, forensicsPath), checkout, env, timeoutMs, maxOutputBytes);
      exitCode = result.code; stdout = result.stdout; stderr = result.stderr;
      status = result.status === "completed" && result.code === 0 ? "completed" : result.status === "completed" ? "error" : result.status;
      if (status === "completed") {
        const verify = await execute(python, ["-m", "god_hand.cli", "verify", forensicsPath], checkout, env, 15_000, 16_384);
        if (verify.status === "completed" && verify.code === 0 && verify.stdout.includes("chain intact")) {
          verification = "chain_intact";
          forensicsHash = createHash("sha256").update(await readFile(forensicsPath)).digest("hex");
        } else {
          verification = "chain_invalid";
          status = "error";
          stderr = [stderr, verify.stderr, verify.stdout].filter(Boolean).join("\n");
        }
      }
    }
  } catch (error) {
    status = "error";
    stderr = error instanceof Error ? error.message : "God Hand replay failed.";
  } finally {
    await rm(tempHome, { recursive: true, force: true });
  }
  return {
    adapter: "god-hand", repository: GOD_HAND_REPOSITORY, producerCommit: GOD_HAND_PIN,
    mode: "monitor", source: "replay", status, exitCode, startedAt, finishedAt: new Date().toISOString(),
    stdout, stderr, forensicsPath, forensicsHash, verification, advisoryOnly: true,
    limitations: [...LIMITATIONS]
  };
}
