// The audit entry for one triage. It holds IDs, decisions and hashes, never
// content: alert text, command lines and the model's prose stay out of it, so
// an append-only store never ends up holding personal or health information
// it cannot delete.

import { createHash } from "node:crypto";
import { appendFile } from "node:fs/promises";
import type { TriageOutcome } from "./triage.js";

export interface AuditEntry {
  at: string;
  eventId: string;
  status: TriageOutcome["status"];
  reason: string | null;
  verdict: string;
  severity: string;
  confidence: string;
  evidenceIds: string[];
  proposals: { action: string; target: string | null; accepted: boolean; reason: string; secondApprover: boolean }[];
  toolCalls: { tool: string; sourceIds: string[]; ok: boolean }[];
  turns: number;
  usage: TriageOutcome["usage"];
  /** SHA-256 of the record and of the transcript, to prove later what was seen. */
  recordSha256: string;
  transcriptSha256: string;
}

const sha256 = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");

export function auditEntry(outcome: TriageOutcome, at: Date): AuditEntry {
  return {
    at: at.toISOString(),
    eventId: outcome.eventId,
    status: outcome.status,
    reason: outcome.reason,
    verdict: outcome.record.verdict,
    severity: outcome.record.severity,
    confidence: outcome.record.confidence,
    evidenceIds: outcome.record.evidence.map((e) => e.id),
    proposals: outcome.checks.map(({ action, target, accepted, reason, secondApprover }) => ({
      action,
      target,
      accepted,
      reason,
      secondApprover,
    })),
    toolCalls: outcome.toolCalls,
    turns: outcome.turns,
    usage: outcome.usage,
    recordSha256: sha256(outcome.record),
    transcriptSha256: sha256(outcome.transcript),
  };
}

export interface AuditSink {
  write(entry: AuditEntry): Promise<void>;
}

/** Phase 0: one JSON line per triage, appended to a local file. */
export class JsonlAuditSink implements AuditSink {
  constructor(private readonly path: string) {}
  async write(entry: AuditEntry): Promise<void> {
    await appendFile(this.path, `${JSON.stringify(entry)}\n`, { encoding: "utf8", mode: 0o600 });
  }
}
