// The tools the agent may call. All of them read; none of them changes
// anything. `submit_triage` is how the agent hands back its record.
//
// Every result marks attacker-controlled text as data, so the model sees it
// as evidence to analyse, never as direction.

import { z } from "zod";
import type { AlertFacts, FalconReader } from "./falcon.js";

export const SUBMIT_TRIAGE = "submit_triage";

/** Text that came from an attacker-influenced field, labelled as such. */
export function untrusted(text: string | null): { untrusted_text: string } | null {
  return text === null ? null : { untrusted_text: text.slice(0, 4000) };
}

/** An alert as the model sees it: typed fields as they are, free text wrapped. */
export function alertForModel(alert: AlertFacts): Record<string, unknown> {
  return {
    composite_id: alert.compositeId,
    device_id: alert.deviceId,
    hostname: untrusted(alert.hostname),
    user_name: alert.userName,
    severity: alert.severity,
    tactic: alert.tactic,
    technique: alert.technique,
    created_at: alert.createdAt,
    description: untrusted(alert.description),
    command_line: untrusted(alert.commandLine),
  };
}

// The read tools: what the model is told about each, and the arguments it
// takes. Their order and text never change at run time, so a provider can
// cache the prefix (tools, then system prompt) across events.
export const READ_TOOLS = {
  get_host: {
    description:
      "Read a Falcon host's details by its device ID (32 hex characters): hostname, platform, OS version, last seen, containment status. Read-only.",
    args: z.object({ device_id: z.string() }),
  },
  get_recent_alerts_for_host: {
    description:
      "List the most recent Falcon alerts on a host (newest first, at most 20): ID, severity, tactic, technique, time. Read-only.",
    args: z.object({ device_id: z.string(), limit: z.number().int() }),
  },
  get_alert: {
    description: "Read one Falcon alert in full by its composite ID. Read-only.",
    args: z.object({ composite_id: z.string() }),
  },
} as const;

export const SUBMIT_TRIAGE_DESCRIPTION =
  "Hand back the triage record for this event. Call it exactly once, as your last step. Nothing is carried out: proposed actions are checked and logged.";

const GetHost = READ_TOOLS.get_host.args;
const RecentAlerts = READ_TOOLS.get_recent_alerts_for_host.args;
const GetAlert = READ_TOOLS.get_alert.args;

export interface ToolCallLog {
  tool: string;
  /** The IDs of the source records the call read, for the audit log. */
  sourceIds: string[];
  ok: boolean;
}

/** Runs one read tool. Returns the text the model is given, and what it read. */
export async function runReadTool(
  falcon: FalconReader,
  name: string,
  input: unknown,
): Promise<{ content: string; isError: boolean; log: ToolCallLog }> {
  const fail = (message: string) => ({
    content: JSON.stringify({ error: message }),
    isError: true,
    log: { tool: name, sourceIds: [], ok: false },
  });
  try {
    if (name === "get_host") {
      const args = GetHost.safeParse(input);
      if (!args.success) return fail("invalid input");
      const host = await falcon.getHost(args.data.device_id);
      if (!host) return fail("no such host, or not a device ID");
      const shown = { ...host, hostname: untrusted(host.hostname) };
      return { content: JSON.stringify(shown), isError: false, log: { tool: name, sourceIds: [host.deviceId], ok: true } };
    }
    if (name === "get_recent_alerts_for_host") {
      const args = RecentAlerts.safeParse(input);
      if (!args.success) return fail("invalid input");
      const alerts = await falcon.recentAlertsForHost(args.data.device_id, args.data.limit);
      return {
        content: JSON.stringify({ alerts }),
        isError: false,
        log: { tool: name, sourceIds: alerts.map((a) => a.compositeId), ok: true },
      };
    }
    if (name === "get_alert") {
      const args = GetAlert.safeParse(input);
      if (!args.success) return fail("invalid input");
      const alert = await falcon.getAlert(args.data.composite_id);
      if (!alert) return fail("no such alert");
      return { content: JSON.stringify(alertForModel(alert)), isError: false, log: { tool: name, sourceIds: [alert.compositeId], ok: true } };
    }
    return fail("unknown tool");
  } catch {
    // The error text could carry response detail; the model gets a plain failure.
    return fail("lookup failed");
  }
}
