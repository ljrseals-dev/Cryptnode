import { createHash, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";

export const WATCHTOWER_REPOSITORY = "ljrseals-dev/watchtower-pattern";
export const WATCHTOWER_PIN = "057289c1d75f5ed2cfd94124aecc8fcb98eee8b5";
export const WATCHTOWER_VERSION = "1.0.3";

export type WatchtowerMode =
  | "files" | "input" | "auth-log" | "mcp-log"
  | "music-tree" | "clap-tree" | "audio-tree" | "audio-call-log";

export interface WatchtowerScanRequest {
  checkoutPath: string;
  targetPath: string;
  mode: WatchtowerMode;
  pythonExecutable?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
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
  inputHash: string;
  rawOutput: string;
  outputHash: string;
  stderr: string;
  limitations: string[];
}

const LIMITATIONS = [
  "Watchtower findings are heuristic advisory signals, not proof of compromise.",
  "A successful process exit does not prove the scanned asset is safe.",
  "The adapter preserves CLI output as an opaque source artifact; it does not infer verified severity.",
  "This adapter does not itself enforce OS-level network isolation, filesystem sandboxing, or CPU/memory quotas.",
  "The Watchtower checkout must be an exact, clean checkout of the pinned commit."
] as const;

export function buildWatchtowerArgs(mode: WatchtowerMode, targetPath: string): string[] {
  if (!targetPath.trim()) throw new Error("targetPath is required");
  const target = resolve(targetPath);
  switch (mode) {
    case "files": return ["harness.py", "scan", target];
    case "input": return ["harness.py", "scan", "--input", target];
    case "auth-log": return ["harness.py", "scan", "--auth-log", target];
    case "mcp-log": return ["harness.py", "scan", "--mcp-log", target];
    case "music-tree": return ["harness.py", "scan", "--music-scan-dir", target];
    case "clap-tree": return ["harness.py", "scan", "--clap-scan-dir", target];
    case "audio-tree": return ["harness.py", "scan", "--audio-scan-dir", target];
    case "audio-call-log": return ["harness.py", "scan", "--audio-call-log", target];
    default: {
      const exhaustive: never = mode;
      throw new Error(`Unsupported Watchtower mode: ${String(exhaustive)}`);
    }
  }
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
    const timer = setTimeout(() => {
      status = "timeout";
      child.kill("SIGKILL");
    }, timeoutMs);
    const collect = (bucket: Buffer[]) => (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > maxOutputBytes) {
        status = "output_limit";
        child.kill("SIGKILL");
        return;
      }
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

export async function runWatchtowerScan(request: WatchtowerScanRequest): Promise<WatchtowerScanResult> {
  if (!request.checkoutPath.trim()) throw new Error("checkoutPath is required");
  const timeoutMs = request.timeoutMs ?? 60_000;
  const maxOutputBytes = request.maxOutputBytes ?? 2 * 1024 * 1024;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 10 * 60_000) throw new Error("timeoutMs must be between 1 and 600000");
  if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1024 || maxOutputBytes > 16 * 1024 * 1024) throw new Error("maxOutputBytes must be between 1024 and 16777216");

  const checkout = resolve(request.checkoutPath);
  const target = resolve(request.targetPath);
  const startedAt = new Date().toISOString();
  const executionId = randomUUID();
  const inputHash = createHash("sha256").update(JSON.stringify({ mode: request.mode, target })).digest("hex");
  const tempHome = await mkdtemp(join(tmpdir(), "cryptnode-watchtower-"));
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: tempHome, USERPROFILE: tempHome, TMPDIR: tempHome, TMP: tempHome, TEMP: tempHome, SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR, PYTHONDONTWRITEBYTECODE: "1", PYTHONNOUSERSITE: "1" };
  let status: WatchtowerScanResult["status"] = "error";
  let exitCode: number | null = null;
  let rawOutput = "";
  let stderr = "";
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
        const args = buildWatchtowerArgs(request.mode, target);
        const result = await run(request.pythonExecutable ?? "python3", args, checkout, env, timeoutMs, maxOutputBytes);
        exitCode = result.code;
        rawOutput = result.stdout;
        stderr = result.stderr;
        status = result.status === "completed" && result.code === 0 ? "completed" : result.status;
        if (result.status === "completed" && result.code !== 0) status = "error";
      }
    }
  } catch (error) {
    status = "error";
    stderr = error instanceof Error ? error.message : "Watchtower process could not be started.";
  } finally {
    await rm(tempHome, { recursive: true, force: true });
  }
  const finishedAt = new Date().toISOString();
  return {
    adapter: "watchtower-pattern", repository: WATCHTOWER_REPOSITORY,
    producerVersion: WATCHTOWER_VERSION, producerCommit: WATCHTOWER_PIN,
    executionId, advisoryOnly: true, status, exitCode, startedAt, finishedAt,
    inputPath: target, inputHash, rawOutput,
    outputHash: createHash("sha256").update(rawOutput).digest("hex"),
    stderr, limitations: [...LIMITATIONS]
  };
}

export async function verifyWatchtowerCheckout(checkoutPath: string): Promise<boolean> {
  const checkout = resolve(checkoutPath);
  const result = await run("git", ["rev-parse", "HEAD"], checkout, process.env, 10_000, 16_384);
  if (result.status !== "completed" || result.code !== 0 || result.stdout.trim() !== WATCHTOWER_PIN) return false;
  const dirty = await run("git", ["status", "--porcelain"], checkout, process.env, 10_000, 16_384);
  return dirty.status === "completed" && dirty.code === 0 && dirty.stdout.trim().length === 0;
}
