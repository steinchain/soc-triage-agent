// What the approval broker will check before any proposal reaches a person.
// Phase 0 runs the same checks and logs the result, so we learn how often the
// agent proposes something that would be refused.
//
// The rule: a target may come only from a typed
// field of the alert that triggered triage, fetched by our code. A target the
// model found through its own lookups, or read in free text, never qualifies.

import type { AlertFacts } from "./falcon.js";
import type { ActionType, ProposedAction } from "./record.js";

export interface ProposalCheck {
  action: ActionType;
  target: string | null;
  accepted: boolean;
  reason: string;
  /** Needs a second approver even when accepted. */
  secondApprover: boolean;
}

export interface ValidationPolicy {
  /** User names and device IDs that no single approver may act on (break-glass, approvers, core services). */
  protectedTargets: ReadonlySet<string>;
}

const norm = (s: string) => s.trim().toLowerCase();

/** Where each action's target must come from, on the triggering alert. */
function allowedTarget(action: ActionType, trigger: AlertFacts): string | null | undefined {
  switch (action) {
    case "contain_host":
      return trigger.deviceId;
    case "revoke_user_sessions":
    case "disable_user":
      return trigger.userName;
    case "open_ticket":
      return undefined; // takes no target
  }
}

export function checkProposal(p: ProposedAction, trigger: AlertFacts, policy: ValidationPolicy): ProposalCheck {
  const base = { action: p.action, target: p.target, secondApprover: p.action === "disable_user" };
  const allowed = allowedTarget(p.action, trigger);

  if (allowed === undefined) {
    return p.target === null
      ? { ...base, accepted: true, reason: "no target" }
      : { ...base, accepted: false, reason: "this action takes no target" };
  }
  if (p.target === null) return { ...base, accepted: false, reason: "a target is required" };
  if (allowed === null) {
    return { ...base, accepted: false, reason: "the triggering alert has no field this action can target" };
  }
  if (norm(p.target) !== norm(allowed)) {
    return { ...base, accepted: false, reason: "target is not the triggering alert's own field" };
  }
  if ([...policy.protectedTargets].some((t) => norm(t) === norm(p.target!))) {
    return { ...base, accepted: true, secondApprover: true, reason: "protected target: needs a second approver" };
  }
  return { ...base, accepted: true, reason: "target matches the triggering alert" };
}

export function checkProposals(
  proposals: readonly ProposedAction[],
  trigger: AlertFacts,
  policy: ValidationPolicy,
): ProposalCheck[] {
  return proposals.map((p) => checkProposal(p, trigger, policy));
}
