import { describe, expect, it } from "vitest";
import type { AlertFacts } from "../src/falcon.js";
import { checkProposal } from "../src/validate.js";

const trigger: AlertFacts = {
  compositeId: "cid:ind:1",
  deviceId: "0123456789abcdef0123456789abcdef",
  hostname: "h",
  userName: "JSmith",
  severity: 50,
  tactic: null,
  technique: null,
  createdAt: null,
  description: null,
  commandLine: null,
};
const policy = { protectedTargets: new Set(["jsmith-admin", "breakglass"]) };

describe("checkProposal", () => {
  it("accepts a user action on the triggering alert's user, ignoring case", () => {
    expect(checkProposal({ action: "revoke_user_sessions", target: "jsmith", rationale: "" }, trigger, policy)).toMatchObject({
      accepted: true,
      secondApprover: false,
    });
  });

  it("always asks for a second approver to disable a user", () => {
    expect(checkProposal({ action: "disable_user", target: "JSmith", rationale: "" }, trigger, policy)).toMatchObject({
      accepted: true,
      secondApprover: true,
    });
  });

  it("needs a second approver for a protected target", () => {
    const t = { ...trigger, userName: "breakglass" };
    expect(checkProposal({ action: "revoke_user_sessions", target: "breakglass", rationale: "" }, t, policy)).toMatchObject({
      accepted: true,
      secondApprover: true,
      reason: "protected target: needs a second approver",
    });
  });

  it("refuses a user action when the triggering alert names no user", () => {
    const t = { ...trigger, userName: null };
    expect(checkProposal({ action: "revoke_user_sessions", target: "jsmith", rationale: "" }, t, policy)).toMatchObject({ accepted: false });
  });

  it("refuses a missing target, and a target on open_ticket", () => {
    expect(checkProposal({ action: "contain_host", target: null, rationale: "" }, trigger, policy).accepted).toBe(false);
    expect(checkProposal({ action: "open_ticket", target: "x", rationale: "" }, trigger, policy).accepted).toBe(false);
    expect(checkProposal({ action: "open_ticket", target: null, rationale: "" }, trigger, policy).accepted).toBe(true);
  });

  it("refuses a user name passed off as a host", () => {
    expect(checkProposal({ action: "contain_host", target: "JSmith", rationale: "" }, trigger, policy).accepted).toBe(false);
  });
});
