/**
 * Shared authorization host. Default DENY. Fail-closed.
 * Path checks are application-level only; they do not constitute an OS sandbox.
 */

import { createHash } from "node:crypto";
import path from "node:path";
import type {
  AuthorizationAuditRecord,
  AuthorizationDecision,
  AuthorizationErrorCode,
  AuthorizationRequest,
  AuthorizationScope,
} from "./types.js";

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function isIsoTimestamp(value: string): boolean {
  return typeof value === "string" && ISO_RE.test(value) && !Number.isNaN(Date.parse(value));
}

function normalizePath(p: string): string {
  // Resolve to absolute and normalize; reject null bytes and empty.
  if (!p || p.includes("\0")) {
    throw new Error("PATH_TRAVERSAL");
  }
  return path.resolve(p);
}

/**
 * Returns true if candidate is strictly under or equal to root after normalization.
 * Does not follow symlinks (caller must use lstat / realpath under isolation).
 */
export function isPathContained(root: string, candidate: string): boolean {
  const r = normalizePath(root);
  const c = normalizePath(candidate);
  if (c === r) return true;
  const prefix = r.endsWith(path.sep) ? r : r + path.sep;
  return c.startsWith(prefix);
}

export function detectPathTraversal(requested: readonly string[], roots: readonly string[]): string | null {
  for (const req of requested) {
    if (req.includes("..") || req.includes("\0") || req.includes("//")) {
      // Still normalize and check containment; explicit ".." is a strong signal.
    }
    let contained = false;
    for (const root of roots) {
      try {
        if (isPathContained(root, req)) {
          contained = true;
          break;
        }
      } catch {
        return req;
      }
    }
    if (!contained) return req;
  }
  return null;
}

export class AuthorizationEngine {
  private readonly auditLog: AuthorizationAuditRecord[] = [];

  /**
   * Evaluate a request. Default DENY on any validation failure.
   * This method never spawns processes.
   */
  evaluate(request: AuthorizationRequest): AuthorizationDecision {
    const decidedAt = new Date().toISOString();
    const deny = (reason: string, code?: AuthorizationErrorCode): AuthorizationDecision => ({
      decision: "DENY",
      reason: code ? `[${code}] ${reason}` : reason,
      policyVersion: request.policy?.version ?? "unknown",
      decidedAt,
      correlationId: request.correlationId,
    });

    // Missing / invalid principal
    if (!request.principal || !request.principal.id || !request.principal.kind) {
      return deny("Invalid or missing principal", "INVALID_PRINCIPAL");
    }

    // Invalid policy
    if (!request.policy || !request.policy.version || !request.policy.id) {
      return deny("Invalid or missing policy", "INVALID_POLICY");
    }

    // Timestamps
    if (!isIsoTimestamp(request.requestedAt)) {
      return deny("requestedAt must be a valid ISO-8601 timestamp", "INVALID_TIMESTAMP");
    }
    if (request.policy.expiresAt) {
      if (!isIsoTimestamp(request.policy.expiresAt)) {
        return deny("policy.expiresAt must be a valid ISO-8601 timestamp", "INVALID_TIMESTAMP");
      }
      if (Date.parse(request.policy.expiresAt) < Date.parse(request.requestedAt)) {
        return deny("Authorization policy has expired", "EXPIRED_AUTHORIZATION");
      }
      if (Date.parse(request.policy.expiresAt) < Date.now()) {
        return deny("Authorization policy has expired relative to current time", "EXPIRED_AUTHORIZATION");
      }
    }

    // Operation must be explicitly listed
    if (!request.scope.operations.includes(request.operation)) {
      return deny(
        `Operation "${request.operation}" not permitted by scope`,
        "OPERATION_MISMATCH",
      );
    }

    // Path containment
    if (!request.scope.roots || request.scope.roots.length === 0) {
      return deny("Scope has no authorized roots", "SCOPE_MISMATCH");
    }
    const traversal = detectPathTraversal(request.requestedPaths, request.scope.roots);
    if (traversal !== null) {
      return deny(
        `Requested path "${traversal}" is outside authorized roots or contains traversal`,
        "PATH_TRAVERSAL",
      );
    }

    // Allowed filesystem roots do NOT establish asset ownership.
    // Additional ownership checks are left to higher-level policy.

    const effectiveScope: AuthorizationScope = {
      roots: [...request.scope.roots],
      operations: [request.operation],
      ...(request.scope.networkDestinations !== undefined
        ? { networkDestinations: [...request.scope.networkDestinations] }
        : {}),
      ...(request.scope.maxCpuMs !== undefined ? { maxCpuMs: request.scope.maxCpuMs } : {}),
      ...(request.scope.maxMemoryMb !== undefined ? { maxMemoryMb: request.scope.maxMemoryMb } : {}),
      ...(request.scope.maxOutputBytes !== undefined ? { maxOutputBytes: request.scope.maxOutputBytes } : {}),
      ...(request.scope.maxWallClockMs !== undefined ? { maxWallClockMs: request.scope.maxWallClockMs } : {}),
    };

    return {
      decision: "ALLOW",
      reason: "All authorization checks passed",
      policyVersion: request.policy.version,
      decidedAt,
      correlationId: request.correlationId,
      effectiveScope,
    };
  }

  /**
   * Record an audit entry. childProcessSpawned must be false when decision is DENY.
   */
  record(request: AuthorizationRequest, decision: AuthorizationDecision, childProcessSpawned: boolean): AuthorizationAuditRecord {
    if (decision.decision === "DENY" && childProcessSpawned) {
      throw new Error("SECURITY_VIOLATION: child process spawned after DENY decision");
    }
    const record: AuthorizationAuditRecord = {
      correlationId: request.correlationId,
      request,
      decision,
      recordedAt: new Date().toISOString(),
      childProcessSpawned,
    };
    this.auditLog.push(record);
    return record;
  }

  getAuditLog(): readonly AuthorizationAuditRecord[] {
    return [...this.auditLog];
  }

  /** Hash a request for evidence correlation. */
  static hashRequest(request: AuthorizationRequest): string {
    const canonical = JSON.stringify({
      correlationId: request.correlationId,
      principalId: request.principal.id,
      targetAsset: request.targetAsset,
      requestedPaths: request.requestedPaths,
      operation: request.operation,
      policyId: request.policy.id,
      policyVersion: request.policy.version,
    });
    return createHash("sha256").update(canonical).digest("hex");
  }
}

/** Singleton host for adapters that choose to share one engine instance. */
export const sharedAuthorizationEngine = new AuthorizationEngine();
