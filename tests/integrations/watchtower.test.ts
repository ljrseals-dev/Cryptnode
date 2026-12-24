import { describe, expect, it } from "vitest";
import { buildWatchtowerArgs, WATCHTOWER_PIN, WATCHTOWER_REPOSITORY } from "../../src/integrations/watchtower/index.js";

describe("Watchtower integration contract", () => {
  it("pins the intended upstream repository and immutable commit", () => {
    expect(WATCHTOWER_REPOSITORY).toBe("ljrseals-dev/watchtower-pattern");
    expect(WATCHTOWER_PIN).toMatch(/^[a-f0-9]{40}$/);
  });

  it("builds argument arrays without shell interpolation", () => {
    expect(buildWatchtowerArgs("mcp-log", "/tmp/log with spaces.jsonl")).toEqual([
      "harness.py", "scan", "--mcp-log", "/tmp/log with spaces.jsonl"
    ]);
    expect(buildWatchtowerArgs("files", "/tmp/target; touch /tmp/nope")).toEqual([
      "harness.py", "scan", "/tmp/target; touch /tmp/nope"
    ]);
  });

  it("rejects empty input paths", () => {
    expect(() => buildWatchtowerArgs("input", " ")).toThrow("targetPath is required");
  });
});
