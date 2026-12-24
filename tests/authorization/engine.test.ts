import { describe, it, expect, beforeEach } from "vitest";
import {
  AuthorizationEngine,
  isPathContained,
  detectPathTraversal,
  type AuthorizationRequest,
} from "../../src/authorization/index.js";

function baseRequest(overrides: Partial<AuthorizationRequest> = {}): AuthorizationRequest {
  return {
    correlationId: "corr-1",
    principal: { id: "operator-1", kind: "human", displayName: "Test Operator" },
    targetAsset: "repo-a",
    requestedPaths: ["/tmp/sandbox/project/src"],
    operation: "static-scan",
    scope: {
      roots: ["/tmp/sandbox/project"],
      operations: ["static-scan", "read-only"],
      maxWallClockMs: 30_000,
      maxOutputBytes: 1_000_000,
    },
    policy: {
      version: "1.0.0",
      id: "policy-test-1",
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    },
    approvalEvidenceId: "ev-approval-1",
    requestedAt: new Date().toISOString(),
    ...overrides,
  };
}

describe("AuthorizationEngine", () => {
  let engine: AuthorizationEngine;

  beforeEach(() => {
    engine = new AuthorizationEngine();
  });

  it("allows a well-formed request inside authorized roots", () => {
    const req = baseRequest();
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("ALLOW");
    expect(decision.effectiveScope?.operations).toEqual(["static-scan"]);
    const audit = engine.record(req, decision, false);
    expect(audit.childProcessSpawned).toBe(false);
  });

  it("omits absent optional scope fields from the effective scope", () => {
    const req = baseRequest({
      scope: { roots: ["/tmp/sandbox/project"], operations: ["static-scan"] },
    });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("ALLOW");
    expect(decision.effectiveScope).toEqual({
      roots: ["/tmp/sandbox/project"],
      operations: ["static-scan"],
    });
    expect(decision.effectiveScope).not.toHaveProperty("networkDestinations");
    expect(decision.effectiveScope).not.toHaveProperty("maxCpuMs");
    expect(decision.effectiveScope).not.toHaveProperty("maxMemoryMb");
    expect(decision.effectiveScope).not.toHaveProperty("maxOutputBytes");
    expect(decision.effectiveScope).not.toHaveProperty("maxWallClockMs");
  });

  it("denies missing principal", () => {
    const req = baseRequest({ principal: { id: "", kind: "human" } });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("DENY");
    expect(decision.reason).toContain("INVALID_PRINCIPAL");
  });

  it("denies invalid policy", () => {
    const req = baseRequest({ policy: { version: "", id: "" } });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("DENY");
    expect(decision.reason).toContain("INVALID_POLICY");
  });

  it("denies expired policy", () => {
    const req = baseRequest({
      policy: {
        version: "1.0.0",
        id: "policy-test-1",
        expiresAt: new Date(Date.now() - 10_000).toISOString(),
      },
    });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("DENY");
    expect(decision.reason).toContain("EXPIRED_AUTHORIZATION");
  });

  it("denies operation not in scope", () => {
    const req = baseRequest({ operation: "remediate" });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("DENY");
    expect(decision.reason).toContain("OPERATION_MISMATCH");
  });

  it("denies path traversal outside roots", () => {
    const req = baseRequest({
      requestedPaths: ["/tmp/sandbox/project/../../etc/passwd"],
    });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("DENY");
    expect(decision.reason).toMatch(/PATH_TRAVERSAL|outside authorized/);
  });

  it("denies path completely outside any root", () => {
    const req = baseRequest({
      requestedPaths: ["/var/log/secrets"],
    });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("DENY");
    expect(decision.reason).toContain("PATH_TRAVERSAL");
  });

  it("records audit and throws if child process claimed on DENY", () => {
    const req = baseRequest({ operation: "remediate" });
    const decision = engine.evaluate(req);
    expect(decision.decision).toBe("DENY");
    expect(() => engine.record(req, decision, true)).toThrow(/SECURITY_VIOLATION/);
    const audit = engine.record(req, decision, false);
    expect(audit.childProcessSpawned).toBe(false);
    expect(engine.getAuditLog()).toHaveLength(1);
  });
});

describe("path helpers", () => {
  it("isPathContained accepts nested paths", () => {
    expect(isPathContained("/tmp/project", "/tmp/project/src/a.ts")).toBe(true);
    expect(isPathContained("/tmp/project", "/tmp/project")).toBe(true);
  });

  it("isPathContained rejects sibling or parent paths", () => {
    expect(isPathContained("/tmp/project", "/tmp/other")).toBe(false);
    expect(isPathContained("/tmp/project", "/tmp")).toBe(false);
  });

  it("detectPathTraversal flags escapes", () => {
    expect(
      detectPathTraversal(["/tmp/project/../secret"], ["/tmp/project"]),
    ).not.toBeNull();
    expect(detectPathTraversal(["/tmp/project/src"], ["/tmp/project"])).toBeNull();
  });
});
