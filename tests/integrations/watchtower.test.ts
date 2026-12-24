import { mkdtemp, mkdir, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
vi.mock("node:child_process", () => ({ spawn: vi.fn(() => { throw new Error("unexpected child process"); }) }));
import {
  buildWatchtowerArgs, isPathWithinRoot, parseWatchtowerFindings, runWatchtowerScan, WATCHTOWER_PIN, WATCHTOWER_REPOSITORY
} from "../../src/integrations/watchtower/index.js";

describe("Watchtower integration contract", () => {
  it("pins the intended upstream repository and immutable commit", () => {
    expect(WATCHTOWER_REPOSITORY).toBe("ljrseals-dev/watchtower-pattern");
    expect(WATCHTOWER_PIN).toMatch(/^[a-f0-9]{40}$/);
  });

  it("passes the isolated database before the scan subcommand", () => {
    expect(buildWatchtowerArgs("mcp-log", "/tmp/log with spaces.jsonl", "/tmp/wt.db")).toEqual([
      "harness.py", "--db", "/tmp/wt.db", "scan", "--mcp-log", "/tmp/log with spaces.jsonl"
    ]);
  });

  it("does not invoke a shell for metacharacters in a target path", () => {
    expect(buildWatchtowerArgs("files", "/tmp/target; touch /tmp/nope", "/tmp/wt.db")).toEqual([
      "harness.py", "--db", "/tmp/wt.db", "scan", "/tmp/target; touch /tmp/nope"
    ]);
  });

  it("rejects empty target and database paths", () => {
    expect(() => buildWatchtowerArgs("input", " ", "/tmp/wt.db")).toThrow("targetPath is required");
    expect(() => buildWatchtowerArgs("input", "/tmp/in", " ")).toThrow("databasePath is required");
  });

  it("normalizes producer findings without elevating their claims", () => {
    const result = parseWatchtowerFindings(JSON.stringify([{
      id: 7, score: 0.8, tier: "high", guidance: "Review", status: "open",
      created_at: "2026-12-23T00:00:00Z", surface: "mcp", tool: "scanner",
      rule_id: "MCP-001", mcp_session_id: "s-1",
      signals: [{ kind: "test", path_or_source: "fixture.jsonl", detail: "signal",
        weight: 0.5, raw: { evidence: "fixture" } }]
    }]));
    expect(result[0]).toMatchObject({
      id: 7, score: 0.8, tier: "high",
      ruleId: "MCP-001", mcpSessionId: "s-1"
    });
    expect(result[0]?.signals[0]).toMatchObject({ kind: "test", pathOrSource: "fixture.jsonl" });
  });

  it("keeps path scope checks canonical and rejects traversal", () => {
    expect(isPathWithinRoot("/srv/approved", "/srv/approved/logs/a.jsonl")).toBe(true);
    expect(isPathWithinRoot("/srv/approved", "/srv/approved")).toBe(true);
    expect(isPathWithinRoot("/srv/approved", "/srv/approved-escape/a.jsonl")).toBe(false);
    expect(isPathWithinRoot("/srv/approved", "/srv/other/a.jsonl")).toBe(false);
  });

  it("rejects malformed finding payloads instead of treating them as empty", () => {
    expect(() => parseWatchtowerFindings("{}")).toThrow("must be an array");
    expect(() => parseWatchtowerFindings('[{"id":"bad"}]')).toThrow("schema mismatch");
  });
  it("denies missing authorization before creating workspace state or spawning a child", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-wt-auth-test-"));
    try {
      const checkout = join(root, "checkout");
      const workspaceRoot = join(root, "workspace");
      const targetPath = join(root, "target.txt");
      await mkdir(checkout);
      await mkdir(workspaceRoot);
      await writeFile(targetPath, "fixture");
      vi.mocked(spawn).mockClear();
      await expect(runWatchtowerScan({
        checkoutPath: checkout, targetPath, allowedRoots: [root], workspaceRoot,
        mode: "files", authorization: undefined as never,
      })).rejects.toThrow(/AUTHORIZATION_DENIED/);
      expect(spawn).not.toHaveBeenCalled();
      expect(await readdir(workspaceRoot)).toEqual([]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

});
