import { describe, expect, it } from "vitest";
import { AuthorizationEngine, type AuthorizationRequest } from "../../src/authorization/index.js";
import { enforceAdapterAuthorization } from "../../src/authorization/adapter-gate.js";

function request(overrides: Partial<AuthorizationRequest> = {}): AuthorizationRequest {
  return {
    correlationId: "rec-04a-test",
    principal: { id: "operator-test", kind: "human" },
    targetAsset: "watchtower:files:/srv/lab/target",
    requestedPaths: ["/srv/lab/checkout", "/srv/lab/target", "/srv/lab/work"],
    operation: "watchtower.scan",
    scope: { roots: ["/srv/lab"], operations: ["watchtower.scan"] },
    policy: { id: "test-policy", version: "1", expiresAt: new Date(Date.now() + 60_000).toISOString() },
    approvalEvidenceId: "approval-fixture-1",
    requestedAt: new Date().toISOString(),
    ...overrides,
  };
}
const binding = {
  operation: "watchtower.scan",
  targetAsset: "watchtower:files:/srv/lab/target",
  requestedPaths: ["/srv/lab/checkout", "/srv/lab/target", "/srv/lab/work"],
  allowedRoots: ["/srv/lab"],
};

describe("adapter authorization gate", () => {
  it("allows only the exact operation, paths, roots and approval reference", () => {
    const engine = new AuthorizationEngine();
    const result = enforceAdapterAuthorization(request(), binding, engine);
    expect(result.decision).toBe("ALLOW");
    expect(engine.getAuditLog()).toHaveLength(1);
    expect(engine.getAuditLog()[0]?.childProcessSpawned).toBe(false);
  });

  it("treats repeated canonical paths as one bound resource", () => {
    const engine = new AuthorizationEngine();
    const duplicateRequest = request({
      requestedPaths: [...binding.requestedPaths, "/srv/lab/work"],
    });
    expect(enforceAdapterAuthorization(duplicateRequest, binding, engine).decision).toBe("ALLOW");
  });

  it("denies and audits a path substitution", () => {
    const engine = new AuthorizationEngine();
    expect(() => enforceAdapterAuthorization(request(), {
      ...binding, requestedPaths: ["/srv/lab/checkout", "/etc/passwd", "/srv/lab/work"],
    }, engine)).toThrow(/AUTHORIZATION_DENIED/);
    expect(engine.getAuditLog()).toHaveLength(1);
    expect(engine.getAuditLog()[0]?.decision.decision).toBe("DENY");
    expect(engine.getAuditLog()[0]?.childProcessSpawned).toBe(false);
  });

  it("denies missing authorization and records a fail-closed audit entry", () => {
    const engine = new AuthorizationEngine();
    expect(() => enforceAdapterAuthorization(undefined, binding, engine)).toThrow(/AUTHORIZATION_DENIED/);
    expect(engine.getAuditLog()).toHaveLength(1);
    expect(engine.getAuditLog()[0]?.decision.decision).toBe("DENY");
    expect(engine.getAuditLog()[0]?.childProcessSpawned).toBe(false);
  });

  it("denies missing approval evidence and unbounded policy", () => {
    const engine = new AuthorizationEngine();
    const missingApproval = request();
    delete missingApproval.approvalEvidenceId;
    expect(() => enforceAdapterAuthorization(missingApproval, binding, engine)).toThrow(/AUTHORIZATION_DENIED/);
    expect(engine.getAuditLog()[0]?.decision.decision).toBe("DENY");

    const noExpiry = request({ policy: { id: "test-policy", version: "1" } });
    expect(() => enforceAdapterAuthorization(noExpiry, binding, engine)).toThrow(/AUTHORIZATION_DENIED/);
    expect(engine.getAuditLog()[1]?.decision.decision).toBe("DENY");
  });
});
