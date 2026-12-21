// Runs Phase 0 triage on one event file:
//
//   node dist/cli.js <event.json> [audit.jsonl]
//
// Prints the triage record and proposal checks; appends a content-free audit
// line. Makes real calls to Falcon and to a model on Amazon Bedrock, so it needs:
//   FALCON_BASE_URL, FALCON_CLIENT_ID, FALCON_CLIENT_SECRET  (read-only API client;
//     keep its secret in a secret store, never in a file)
//   TRIAGE_MODEL             a Bedrock model id, or an application inference profile's ARN
//   TRIAGE_BASE_MODEL        the model behind that profile, such as global.zai.glm-5.3
//   TRIAGE_BEDROCK_ROLE_ARN  optional: the role to assume for the model calls
//   AWS credentials the AWS SDK can find (the task role; by hand, AWS_PROFILE), and AWS_REGION
//   TRIAGE_PROTECTED_TARGETS  optional, comma-separated user names and device IDs
//   TRIAGE_ORGANISATION       optional, who the alerts belong to, for the prompt
//
// Alert text can hold personal information. Decide where the model may run
// before pointing this at live data.

import { readFile } from "node:fs/promises";
import { auditEntry, JsonlAuditSink } from "./audit.js";
import { FalconEvent } from "./event.js";
import { HttpFalconReader } from "./falcon.js";
import { bedrockModel } from "./model.js";
import { triage } from "./triage.js";

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

async function main(argv: string[]): Promise<number> {
  const [eventPath, auditPath = "triage-audit.jsonl"] = argv;
  if (!eventPath) {
    console.error("usage: node dist/cli.js <event.json> [audit.jsonl]");
    return 2;
  }
  const event = FalconEvent.parse(JSON.parse(await readFile(eventPath, "utf8")));
  const falcon = new HttpFalconReader(required("FALCON_BASE_URL"), required("FALCON_CLIENT_ID"), required("FALCON_CLIENT_SECRET"));
  const protectedTargets = new Set(
    (process.env["TRIAGE_PROTECTED_TARGETS"] ?? "").split(",").map((s) => s.trim()).filter(Boolean),
  );

  const outcome = await triage(event, { model: bedrockModel(process.env), falcon, policy: { protectedTargets }, organisation: process.env["TRIAGE_ORGANISATION"] });
  await new JsonlAuditSink(auditPath).write(auditEntry(outcome, new Date()));

  console.log(JSON.stringify({ status: outcome.status, reason: outcome.reason, record: outcome.record, checks: outcome.checks }, null, 2));
  return outcome.status === "completed" ? 0 : 3;
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : "triage failed");
    process.exit(1);
  },
);
