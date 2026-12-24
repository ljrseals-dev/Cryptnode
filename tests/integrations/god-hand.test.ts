import { describe, expect, it } from "vitest";
import { buildGodHandReplayArgs, isGodHandPathWithinRoot, GOD_HAND_PIN } from "../../src/integrations/god-hand/index.js";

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
});
