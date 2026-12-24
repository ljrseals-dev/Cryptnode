import { mkdtemp, mkdir, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { describe, expect, it, vi } from "vitest";
vi.mock("node:child_process", () => ({ spawn: vi.fn(() => { throw new Error("unexpected child process"); }) }));
import { buildGodHandReplayArgs, isGodHandPathWithinRoot, runGodHandReplay, GOD_HAND_PIN } from "../../src/integrations/god-hand/index.js";

describe("God Hand monitor-only integration", () => {
  it("pins the expected repository revision", () => expect(GOD_HAND_PIN).toMatch(/^[a-f0-9]{40}$/));
  it("forces replay source and monitor mode", () => {
    const args = buildGodHandReplayArgs("/tmp/config", "/tmp/events.jsonl", "/tmp/forensics.jsonl");
    expect(args).toContain("--source");
    expect(args[args.indexOf("--source") + 1]).toBe("replay");
    expect(args).toContain("--mode");
    expect(args[args.indexOf("--mode") + 1]).toBe("monitor");
    expect(args).not.toContain("ebpf");
  });
  it("rejects missing arguments", () => expect(() => buildGodHandReplayArgs("", "/tmp/events", "/tmp/out")).toThrow());
  it("uses path-boundary-aware authorization", () => {
    expect(isGodHandPathWithinRoot("/srv/lab", "/srv/lab/events.jsonl")).toBe(true);
    expect(isGodHandPathWithinRoot("/srv/lab", "/srv/lab-escape/events.jsonl")).toBe(false);
  });
  it("denies missing authorization before creating workspace state or spawning a child", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-gh-auth-test-"));
    try {
      const checkout = join(root, "checkout");
      const configRoot = join(root, "config");
      const workspaceRoot = join(root, "workspace");
      const replayFile = join(root, "replay.jsonl");
      await mkdir(checkout);
      await mkdir(configRoot);
      await mkdir(workspaceRoot);
      await writeFile(replayFile, "{}\\n");
      vi.mocked(spawn).mockClear();
      await expect(runGodHandReplay({
        checkoutPath: checkout, configRoot, replayFile,
        forensicsPath: join(workspaceRoot, "forensics.jsonl"),
        allowedRoots: [root], workspaceRoot, authorization: undefined as never,
      })).rejects.toThrow(/AUTHORIZATION_DENIED/);
      expect(spawn).not.toHaveBeenCalled();
      expect(await readdir(workspaceRoot)).toEqual([]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

});
