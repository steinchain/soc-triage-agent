// The triage record: what the agent hands back for one event, and the
// catalogue of actions it may propose. Phase 0 proposes to no one: the
// proposals are validated and logged so their quality can be measured.

import { z } from "zod";

/** The only actions the agent may propose. Adding one is a reviewed code change. */
export const ACTIONS = ["contain_host", "revoke_user_sessions", "disable_user", "open_ticket"] as const;
export type ActionType = (typeof ACTIONS)[number];

export const VERDICTS = ["malicious", "suspicious", "benign", "false_positive", "needs_human"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;
export const CONFIDENCES = ["high", "medium", "low"] as const;
export const EVIDENCE_SOURCES = ["falcon_alert", "falcon_host"] as const;

export const ProposedAction = z.object({
  action: z.enum(ACTIONS),
  /** The device ID or user name the action applies to; null for open_ticket. */
  target: z.string().min(1).max(256).nullable(),
  /** Why, in one or two sentences. Shown to an approver apart from the action itself. */
  rationale: z.string().max(1000),
});
export type ProposedAction = z.infer<typeof ProposedAction>;

export const Evidence = z.object({
  source: z.enum(EVIDENCE_SOURCES),
  /** The source record's own ID, so a person can open it. */
  id: z.string().min(1).max(512),
  fact: z.string().max(500),
});

export const TriageRecord = z.object({
  verdict: z.enum(VERDICTS),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(CONFIDENCES),
  summary: z.string().min(1).max(2000),
  evidence: z.array(Evidence).max(30),
  proposed_actions: z.array(ProposedAction).max(5),
});
export type TriageRecord = z.infer<typeof TriageRecord>;

/** The record used when triage cannot finish: the event goes to a person. */
export function needsHumanRecord(summary: string): TriageRecord {
  return { verdict: "needs_human", severity: "medium", confidence: "low", summary, evidence: [], proposed_actions: [] };
}
