import { randomUUID } from "node:crypto";
import { hostname } from "node:os";
import { join, resolve } from "node:path";
import {
  mkdir, lstat, open, readFile, readdir, rename, unlink, realpath,
  type FileHandle,
} from "node:fs/promises";
import {
  sha256Hex, validateEvidenceRecord, verifyIntegrity,
  type EvidenceRecord,
} from "./provenance.js";
import type { ClaimKind, ClaimResolution, IntelligenceClaim } from "../intelligence/claims.js";

const EVENT_SCHEMA_VERSION = 1 as const;
const EVENT_FILE_RE = /^(\d{20})-([a-f0-9]{64})\.json$/;
const HASH_RE = /^[a-f0-9]{64}$/;
const CLAIM_KINDS: readonly ClaimKind[] = [
  "cvss-vector", "severity", "affected-version", "fixed-version", "version-range", "exploit-status", "exploited-vulnerability", "ransomware-campaign-use", "remediation",
];
const CLAIM_VERIFICATIONS = [
  "unverified", "source-reported", "independently-verified", "disputed",
] as const;

export type EvidenceStoreEventType =
  | "evidence.recorded"
  | "claim.recorded"
  | "claim-resolution.recorded";

export interface EvidenceStoreEvent {
  schemaVersion: typeof EVENT_SCHEMA_VERSION;
  sequence: number;
  eventId: string;
  eventType: EvidenceStoreEventType;
  recordedAt: string;
  previousEventHash: string | null;
  payload: Record<string, unknown>;
  eventHash: string;
}

export interface StoredEvidence {
  record: EvidenceRecord;
  bytes: Uint8Array;
}

export interface EvidenceStoreVerification {
  ok: true;
  eventCount: number;
  evidenceCount: number;
  claimCount: number;
  claimResolutionCount: number;
  latestEventHash: string | null;
}

interface StoreState {
  events: EvidenceStoreEvent[];
  evidence: Map<string, EvidenceRecord>;
  claims: Map<string, IntelligenceClaim>;
  resolutions: Map<string, ClaimResolution>;
}

interface LockMetadata {
  pid: number;
  host: string;
  nonce: string;
  createdAt: string;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function validTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function cloneJson<T>(value: T): T {
  const serialized = JSON.stringify(value);
  if (serialized === undefined) throw new Error("STORE_NON_JSON_VALUE");
  return JSON.parse(serialized) as T;
}

function eventBody(event: Omit<EvidenceStoreEvent, "eventHash">): Omit<EvidenceStoreEvent, "eventHash"> {
  return {
    schemaVersion: event.schemaVersion,
    sequence: event.sequence,
    eventId: event.eventId,
    eventType: event.eventType,
    recordedAt: event.recordedAt,
    previousEventHash: event.previousEventHash,
    payload: event.payload,
  };
}

function computeEventHash(event: Omit<EvidenceStoreEvent, "eventHash">): string {
  return sha256Hex(JSON.stringify(eventBody(event)));
}

function validateClaim(value: unknown): string[] {
  if (!isObject(value)) return ["claim must be an object"];
  const errors: string[] = [];
  for (const field of ["id", "subjectId", "sourceEvidenceId", "sourceName"] as const) {
    if (!nonEmpty(value[field])) errors.push(`${field} is required`);
  }
  if (!(CLAIM_KINDS as readonly unknown[]).includes(value.kind)) errors.push("kind is invalid");
  if (value.sourcePath !== undefined && !nonEmpty(value.sourcePath)) errors.push("sourcePath must be a non-empty string when supplied");
  if (!(CLAIM_VERIFICATIONS as readonly unknown[]).includes(value.verification)) errors.push("verification is invalid");
  if (!validTimestamp(value.observedAt)) errors.push("observedAt must be a valid timestamp");
  if (!("value" in value) || value.value === undefined) errors.push("value is required");
  else {
    try { JSON.stringify(value.value); }
    catch { errors.push("value must be JSON serializable"); }
  }
  return errors;
}

function validateResolution(value: unknown): string[] {
  if (!isObject(value)) return ["resolution must be an object"];
  const errors: string[] = [];
  for (const field of ["id", "subjectId", "rationale", "decidedBy"] as const) {
    if (!nonEmpty(value[field])) errors.push(`${field} is required`);
  }
  if (!(CLAIM_KINDS as readonly unknown[]).includes(value.kind)) errors.push("kind is invalid");
  if (!validTimestamp(value.decidedAt)) errors.push("decidedAt must be a valid timestamp");
  if (!Array.isArray(value.claimIds) || value.claimIds.length < 2 ||
      !value.claimIds.every(nonEmpty) || new Set(value.claimIds).size !== value.claimIds.length) {
    errors.push("claimIds must contain at least two unique claim IDs");
  }
  if (value.outcome !== "resolved" && value.outcome !== "unresolved") {
    errors.push("outcome must be resolved or unresolved");
  }
  if (value.outcome === "resolved") {
    if (!nonEmpty(value.selectedClaimId) || !Array.isArray(value.claimIds) ||
        !value.claimIds.includes(value.selectedClaimId)) {
      errors.push("resolved outcome requires selectedClaimId from claimIds");
    }
  } else if (value.selectedClaimId !== undefined) {
    errors.push("unresolved outcome must not include selectedClaimId");
  }
  return errors;
}

async function assertDirectory(path: string): Promise<void> {
  const info = await lstat(path);
  if (info.isSymbolicLink() || !info.isDirectory()) {
    throw new Error(`STORE_UNSAFE_DIRECTORY: ${path}`);
  }
}

async function ensureDirectory(path: string): Promise<void> {
  await mkdir(path, { recursive: true, mode: 0o700 });
  await assertDirectory(path);
}

async function syncDirectory(path: string): Promise<void> {
  let handle: FileHandle | undefined;
  try {
    handle = await open(path, "r");
    await handle.sync();
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (process.platform === "win32" && ["EISDIR", "EPERM", "EINVAL", "ENOTSUP"].includes(code ?? "")) return;
    throw error;
  } finally {
    await handle?.close();
  }
}

function eventFilename(sequence: number, hash: string): string {
  return `${String(sequence).padStart(20, "0")}-${hash}.json`;
}

function emptyState(): StoreState {
  return { events: [], evidence: new Map(), claims: new Map(), resolutions: new Map() };
}

function applyEvent(state: StoreState, event: EvidenceStoreEvent): void {
  const payload = event.payload;
  switch (event.eventType) {
    case "evidence.recorded": {
      const record = payload.record as EvidenceRecord;
      if (state.evidence.has(record.id)) throw new Error(`STORE_DUPLICATE_EVIDENCE_ID: ${record.id}`);
      state.evidence.set(record.id, cloneJson(record));
      break;
    }
    case "claim.recorded": {
      const claim = payload.claim as IntelligenceClaim;
      if (state.claims.has(claim.id)) throw new Error(`STORE_DUPLICATE_CLAIM_ID: ${claim.id}`);
      if (!state.evidence.has(claim.sourceEvidenceId)) {
        throw new Error(`STORE_CLAIM_SOURCE_MISSING: ${claim.sourceEvidenceId}`);
      }
      state.claims.set(claim.id, cloneJson(claim));
      break;
    }
    case "claim-resolution.recorded": {
      const resolution = payload.resolution as ClaimResolution;
      if (state.resolutions.has(resolution.id)) throw new Error(`STORE_DUPLICATE_RESOLUTION_ID: ${resolution.id}`);
      const related = resolution.claimIds.map(id => state.claims.get(id));
      if (related.some(claim => !claim)) throw new Error("STORE_RESOLUTION_CLAIM_MISSING");
      if (related.some(claim => claim!.subjectId !== resolution.subjectId || claim!.kind !== resolution.kind)) {
        throw new Error("STORE_RESOLUTION_SCOPE_MISMATCH");
      }
      if (new Set(related.map(claim => JSON.stringify(claim!.value))).size < 2) {
        throw new Error("STORE_RESOLUTION_NOT_A_CONFLICT");
      }
      state.resolutions.set(resolution.id, cloneJson(resolution));
      break;
    }
  }
  state.events.push(event);
}

async function readAndVerifyState(root: string): Promise<StoreState> {
  const eventsPath = join(root, "events");
  const eventsInfo = await lstat(eventsPath);
  if (eventsInfo.isSymbolicLink() || !eventsInfo.isDirectory()) throw new Error("STORE_UNSAFE_EVENT_DIRECTORY");
  const names = await readdir(eventsPath);
  const eventNames: string[] = [];
  for (const name of names) {
    if (name.startsWith(".tmp-")) continue;
    if (!EVENT_FILE_RE.test(name)) throw new Error(`STORE_UNEXPECTED_EVENT_FILE: ${name}`);
    eventNames.push(name);
  }
  eventNames.sort();
  const state = emptyState();
  let previousHash: string | null = null;
  for (let index = 0; index < eventNames.length; index += 1) {
    const name = eventNames[index]!;
    const eventPath = join(eventsPath, name);
    const eventInfo = await lstat(eventPath);
    if (eventInfo.isSymbolicLink() || !eventInfo.isFile()) throw new Error(`STORE_EVENT_NOT_REGULAR_FILE: ${name}`);
    const raw = await readFile(eventPath, "utf8");
    let parsed: unknown;
    try { parsed = JSON.parse(raw); }
    catch { throw new Error(`STORE_EVENT_JSON_INVALID: ${name}`); }
    if (!isObject(parsed) || !isObject(parsed.payload)) throw new Error(`STORE_EVENT_INVALID: ${name}`);
    const event = parsed as unknown as EvidenceStoreEvent;
    if (event.schemaVersion !== EVENT_SCHEMA_VERSION ||
        event.sequence !== index + 1 ||
        !nonEmpty(event.eventId) ||
        !validTimestamp(event.recordedAt) ||
        (event.previousEventHash !== null && !HASH_RE.test(event.previousEventHash)) ||
        !HASH_RE.test(event.eventHash) ||
        event.previousEventHash !== previousHash) {
      throw new Error(`STORE_EVENT_CHAIN_INVALID: ${name}`);
    }
    if (event.eventType !== "evidence.recorded" &&
        event.eventType !== "claim.recorded" &&
        event.eventType !== "claim-resolution.recorded") {
      throw new Error(`STORE_EVENT_TYPE_INVALID: ${name}`);
    }
    const { eventHash, ...body } = event;
    if (computeEventHash(body) !== eventHash || name !== eventFilename(event.sequence, eventHash)) {
      throw new Error(`STORE_EVENT_HASH_INVALID: ${name}`);
    }
    if (event.eventType === "evidence.recorded") {
      const errors = validateEvidenceRecord(event.payload.record);
      if (errors.length > 0) throw new Error(`STORE_EVIDENCE_EVENT_INVALID: ${errors.join("; ")}`);
    } else if (event.eventType === "claim.recorded") {
      const errors = validateClaim(event.payload.claim);
      if (errors.length > 0) throw new Error(`STORE_CLAIM_EVENT_INVALID: ${errors.join("; ")}`);
    } else {
      const errors = validateResolution(event.payload.resolution);
      if (errors.length > 0) throw new Error(`STORE_RESOLUTION_EVENT_INVALID: ${errors.join("; ")}`);
    }
    applyEvent(state, event);
    previousHash = eventHash;
  }
  return state;
}

export class EvidenceStore {
  private closed = false;
  private poisoned = false;

  private constructor(
    private readonly root: string,
    private readonly lockPath: string,
    private readonly lockNonce: string,
    private readonly lockHandle: FileHandle,
    private state: StoreState,
  ) {}

  /**
   * Open a single-writer store. A process-wide exclusive lock is held until close().
   * If a process crashes, call recoverStaleLock() after confirming the prior PID is dead.
   */
  static async open(rootPath: string): Promise<EvidenceStore> {
    if (!nonEmpty(rootPath)) throw new Error("STORE_ROOT_REQUIRED");
    const requestedRoot = resolve(rootPath);
    await ensureDirectory(requestedRoot);
    const root = await realpath(requestedRoot);
    const eventsPath = join(root, "events");
    const blobRoot = join(root, "blobs", "sha256");
    await ensureDirectory(eventsPath);
    await ensureDirectory(join(root, "blobs"));
    await ensureDirectory(blobRoot);
    await syncDirectory(root);

    const lockPath = join(root, ".writer.lock");
    const lockNonce = randomUUID();
    let lockHandle: FileHandle;
    try {
      lockHandle = await open(lockPath, "wx", 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") {
        throw new Error("STORE_LOCKED: another writer holds the store lock; inspect or recover a stale lock");
      }
      throw error;
    }

    try {
      const metadata: LockMetadata = {
        pid: process.pid, host: hostname(), nonce: lockNonce, createdAt: new Date().toISOString(),
      };
      await lockHandle.writeFile(JSON.stringify(metadata));
      await lockHandle.sync();
      await syncDirectory(root);
      const state = await readAndVerifyState(root);
      const store = new EvidenceStore(root, lockPath, lockNonce, lockHandle, state);
      await store.verify();
      return store;
    } catch (error) {
      await lockHandle.close();
      await unlink(lockPath).catch(() => undefined);
      throw error;
    }
  }

  static async recoverStaleLock(rootPath: string): Promise<void> {
    const root = resolve(rootPath);
    const lockPath = join(root, ".writer.lock");
    const before = await lstat(lockPath);
    if (before.isSymbolicLink() || !before.isFile()) throw new Error("STORE_LOCK_INVALID");
    let metadata: unknown;
    try { metadata = JSON.parse(await readFile(lockPath, "utf8")); }
    catch { throw new Error("STORE_LOCK_METADATA_INVALID"); }
    if (!isObject(metadata) || !Number.isSafeInteger(metadata.pid) ||
        !nonEmpty(metadata.host) || !nonEmpty(metadata.nonce) || !validTimestamp(metadata.createdAt)) {
      throw new Error("STORE_LOCK_METADATA_INVALID");
    }
    if (metadata.host !== hostname()) throw new Error("STORE_LOCK_REMOTE_OWNER_UNKNOWN");
    try {
      process.kill(metadata.pid as number, 0);
      throw new Error("STORE_LOCK_OWNER_STILL_ALIVE");
    } catch (error) {
      if (error instanceof Error && error.message === "STORE_LOCK_OWNER_STILL_ALIVE") throw error;
      if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
    }
    const current = await lstat(lockPath);
    if (current.dev !== before.dev || current.ino !== before.ino) throw new Error("STORE_LOCK_CHANGED_DURING_RECOVERY");
    await unlink(lockPath);
  }

  private assertOpen(): void {
    if (this.closed) throw new Error("STORE_CLOSED");
    if (this.poisoned) throw new Error("STORE_DURABILITY_UNCERTAIN: close and reopen the store before further operations");
  }

  private blobPath(hash: string): string {
    if (!HASH_RE.test(hash)) throw new Error("STORE_INVALID_CONTENT_HASH");
    return join(this.root, "blobs", "sha256", hash.slice(0, 2), hash);
  }

  private async putBlob(bytes: Uint8Array, hash: string): Promise<void> {
    const destination = this.blobPath(hash);
    const blobsPath = join(this.root, "blobs");
    const shaRoot = join(blobsPath, "sha256");
    const directory = join(shaRoot, hash.slice(0, 2));
    await ensureDirectory(blobsPath);
    await ensureDirectory(shaRoot);
    await ensureDirectory(directory);
    await syncDirectory(shaRoot);
    try {
      const existingInfo = await lstat(destination);
      if (existingInfo.isSymbolicLink() || !existingInfo.isFile()) throw new Error("STORE_BLOB_NOT_REGULAR_FILE");
      const existing = await readFile(destination);
      if (sha256Hex(existing) !== hash) throw new Error("STORE_EXISTING_BLOB_CORRUPT");
      return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }

    const temporary = join(directory, `.tmp-${randomUUID()}`);
    const handle = await open(temporary, "wx", 0o600);
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, destination);
    await syncDirectory(directory);
  }

  private async appendEvent(
    eventType: EvidenceStoreEventType,
    payload: Record<string, unknown>,
  ): Promise<EvidenceStoreEvent> {
    const previousEventHash = this.state.events.at(-1)?.eventHash ?? null;
    const body: Omit<EvidenceStoreEvent, "eventHash"> = {
      schemaVersion: EVENT_SCHEMA_VERSION,
      sequence: this.state.events.length + 1,
      eventId: randomUUID(),
      eventType,
      recordedAt: new Date().toISOString(),
      previousEventHash,
      payload: cloneJson(payload),
    };
    const event: EvidenceStoreEvent = { ...body, eventHash: computeEventHash(body) };
    const eventsPath = join(this.root, "events");
    await assertDirectory(eventsPath);
    const temporary = join(eventsPath, `.tmp-${randomUUID()}`);
    const finalPath = join(eventsPath, eventFilename(event.sequence, event.eventHash));
    const handle = await open(temporary, "wx", 0o600);
    try {
      await handle.writeFile(JSON.stringify(event) + "\n", "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, finalPath);
    try {
      await syncDirectory(eventsPath);
    } catch (error) {
      this.poisoned = true;
      throw new Error(`STORE_EVENT_COMMIT_UNCERTAIN: ${error instanceof Error ? error.message : "directory sync failed"}`);
    }
    return event;
  }

  async recordEvidence(recordInput: EvidenceRecord, inputBytes: Uint8Array): Promise<EvidenceRecord> {
    this.assertOpen();
    const record = cloneJson(recordInput);
    const errors = validateEvidenceRecord(record);
    if (errors.length > 0) throw new Error(`STORE_EVIDENCE_INVALID: ${errors.join("; ")}`);
    if (!(inputBytes instanceof Uint8Array)) throw new Error("STORE_BYTES_REQUIRED");
    const bytes = Buffer.from(inputBytes);
    if (!verifyIntegrity(record, bytes)) throw new Error("STORE_CONTENT_HASH_MISMATCH");

    const existing = this.state.evidence.get(record.id);
    if (existing) {
      if (JSON.stringify(existing) !== JSON.stringify(record)) throw new Error("STORE_EVIDENCE_ID_CONFLICT");
      return cloneJson(existing);
    }

    await this.putBlob(bytes, record.contentHash);
    const event = await this.appendEvent("evidence.recorded", { record });
    applyEvent(this.state, event);
    return cloneJson(record);
  }

  private async readBlob(hash: string): Promise<Buffer> {
    const blobsPath = join(this.root, "blobs");
    const shaRoot = join(blobsPath, "sha256");
    const prefix = join(shaRoot, hash.slice(0, 2));
    await assertDirectory(blobsPath);
    await assertDirectory(shaRoot);
    await assertDirectory(prefix);
    const path = this.blobPath(hash);
    const info = await lstat(path);
    if (info.isSymbolicLink() || !info.isFile()) throw new Error("STORE_BLOB_NOT_REGULAR_FILE");
    return readFile(path);
  }

  async readEvidence(id: string): Promise<StoredEvidence | null> {
    this.assertOpen();
    const record = this.state.evidence.get(id);
    if (!record) return null;
    const bytes = await this.readBlob(record.contentHash);
    if (!verifyIntegrity(record, bytes)) throw new Error(`STORE_BLOB_INTEGRITY_FAILED: ${id}`);
    return { record: cloneJson(record), bytes: Uint8Array.from(bytes) };
  }

  listEvidence(): EvidenceRecord[] {
    this.assertOpen();
    return [...this.state.evidence.values()].map(record => cloneJson(record));
  }

  async appendClaim(claimInput: IntelligenceClaim): Promise<IntelligenceClaim> {
    this.assertOpen();
    const claim = cloneJson(claimInput);
    const errors = validateClaim(claim);
    if (errors.length > 0) throw new Error(`STORE_CLAIM_INVALID: ${errors.join("; ")}`);
    if (!this.state.evidence.has(claim.sourceEvidenceId)) throw new Error("STORE_CLAIM_SOURCE_MISSING");
    const existing = this.state.claims.get(claim.id);
    if (existing) {
      if (JSON.stringify(existing) !== JSON.stringify(claim)) throw new Error("STORE_CLAIM_ID_CONFLICT");
      return cloneJson(existing);
    }
    const event = await this.appendEvent("claim.recorded", { claim });
    applyEvent(this.state, event);
    return cloneJson(claim);
  }

  async recordClaimResolution(input: ClaimResolution): Promise<ClaimResolution> {
    this.assertOpen();
    const resolution = cloneJson(input);
    const errors = validateResolution(resolution);
    if (errors.length > 0) throw new Error(`STORE_RESOLUTION_INVALID: ${errors.join("; ")}`);
    const claims = resolution.claimIds.map(id => this.state.claims.get(id));
    if (claims.some(claim => !claim)) throw new Error("STORE_RESOLUTION_CLAIM_MISSING");
    if (claims.some(claim => claim!.subjectId !== resolution.subjectId || claim!.kind !== resolution.kind)) {
      throw new Error("STORE_RESOLUTION_SCOPE_MISMATCH");
    }
    if (new Set(claims.map(claim => JSON.stringify(claim!.value))).size < 2) {
      throw new Error("STORE_RESOLUTION_NOT_A_CONFLICT");
    }
    const existing = this.state.resolutions.get(resolution.id);
    if (existing) {
      if (JSON.stringify(existing) !== JSON.stringify(resolution)) throw new Error("STORE_RESOLUTION_ID_CONFLICT");
      return cloneJson(existing);
    }
    const event = await this.appendEvent("claim-resolution.recorded", { resolution });
    applyEvent(this.state, event);
    return cloneJson(resolution);
  }

  listClaims(subjectId?: string, kind?: ClaimKind): IntelligenceClaim[] {
    this.assertOpen();
    return [...this.state.claims.values()]
      .filter(claim => (subjectId === undefined || claim.subjectId === subjectId) &&
        (kind === undefined || claim.kind === kind))
      .map(claim => cloneJson(claim));
  }

  listClaimResolutions(subjectId?: string): ClaimResolution[] {
    this.assertOpen();
    return [...this.state.resolutions.values()]
      .filter(resolution => subjectId === undefined || resolution.subjectId === subjectId)
      .map(resolution => cloneJson(resolution));
  }

  async verify(): Promise<EvidenceStoreVerification> {
    this.assertOpen();
    const rebuilt = await readAndVerifyState(this.root);
    for (const record of rebuilt.evidence.values()) {
      const bytes = await this.readBlob(record.contentHash);
      if (!verifyIntegrity(record, bytes)) throw new Error(`STORE_BLOB_INTEGRITY_FAILED: ${record.id}`);
    }
    if (rebuilt.events.length !== this.state.events.length ||
        rebuilt.events.at(-1)?.eventHash !== this.state.events.at(-1)?.eventHash) {
      throw new Error("STORE_STATE_CHANGED_OR_CORRUPT");
    }
    return {
      ok: true,
      eventCount: rebuilt.events.length,
      evidenceCount: rebuilt.evidence.size,
      claimCount: rebuilt.claims.size,
      claimResolutionCount: rebuilt.resolutions.size,
      latestEventHash: rebuilt.events.at(-1)?.eventHash ?? null,
    };
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    let metadata: unknown;
    try { metadata = JSON.parse(await readFile(this.lockPath, "utf8")); }
    catch { await this.lockHandle.close(); throw new Error("STORE_LOCK_LOST"); }
    await this.lockHandle.close();
    if (!isObject(metadata) || metadata.nonce !== this.lockNonce) throw new Error("STORE_LOCK_OWNERSHIP_CHANGED");
    await unlink(this.lockPath);
    await syncDirectory(this.root);
  }
}
