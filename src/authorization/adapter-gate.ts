/**
 * Adapter authorization gate.
 *
 * The adapter enforces operation/path binding before any workspace creation or
 * subprocess. The supplied AuthorizationRequest is an assertion from the host;
 * this gate does not authenticate the principal or independently validate the
 * approval evidence/policy against an external trusted authority.
 */
import path from "node:path";
import { AuthorizationEngine, sharedAuthorizationEngine } from "./engine.js";
import type { AuthorizationDecision, AuthorizationRequest } from "./types.js";

export interface AdapterAuthorizationBinding {
  operation: string;
  targetAsset: string;
  requestedPaths: readonly string[];
  allowedRoots: readonly string[];
}

function normalized(values: readonly string[]): string[] {
  return [...new Set(values.map(value => path.resolve(value)))].sort();
}

function sameSet(left: readonly string[], right: readonly string[]): boolean {
  const a = normalized(left);
  const b = normalized(right);
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function missingRequest(binding: AdapterAuthorizationBinding): AuthorizationRequest {
  return {
    correlationId: "missing-authorization",
    principal: { id: "", kind: "human" },
    targetAsset: binding.targetAsset,
    requestedPaths: [...binding.requestedPaths],
    operation: binding.operation,
    scope: { roots: [...binding.allowedRoots], operations: [] },
    policy: { id: "", version: "" },
    requestedAt: new Date().toISOString(),
  };
}

/**
 * Evaluate and audit an adapter invocation. DENY is recorded before throwing.
 * ALLOW is recorded before the caller creates workspaces or launches a child.
 */
export function enforceAdapterAuthorization(
  request: AuthorizationRequest | undefined,
  binding: AdapterAuthorizationBinding,
  engine: AuthorizationEngine = sharedAuthorizationEngine,
): AuthorizationDecision {
  const candidate = request ?? missingRequest(binding);
  let decision = engine.evaluate(candidate);
  const exactBinding =
    candidate.operation === binding.operation &&
    candidate.targetAsset === binding.targetAsset &&
    Array.isArray(candidate.requestedPaths) &&
    sameSet(candidate.requestedPaths, binding.requestedPaths) &&
    Array.isArray(candidate.scope?.roots) &&
    sameSet(candidate.scope.roots, binding.allowedRoots) &&
    Array.isArray(candidate.scope?.operations) &&
    candidate.scope.operations.length === 1 &&
    candidate.scope.operations[0] === binding.operation &&
    candidate.principal?.kind === "human" &&
    typeof candidate.approvalEvidenceId === "string" &&
    candidate.approvalEvidenceId.trim().length > 0 &&
    typeof candidate.policy?.expiresAt === "string" &&
    candidate.policy.expiresAt.trim().length > 0;

  if (!exactBinding && decision.decision !== "DENY") {
    decision = {
      ...decision,
      decision: "DENY",
      reason: "[SCOPE_MISMATCH] Authorization does not exactly bind the adapter operation, paths, roots, and approval reference",
    };
  } else if (!exactBinding && decision.decision === "DENY") {
    decision = {
      ...decision,
      reason: `${decision.reason}; adapter operation/path/approval binding is incomplete`,
    };
  }

  engine.record(candidate, decision, false);
  if (decision.decision !== "ALLOW") {
    throw new Error(`AUTHORIZATION_DENIED: ${decision.reason}`);
  }
  return decision;
}
