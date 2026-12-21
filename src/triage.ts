// The triage of one event. Phase 0 (shadow): the agent reads, writes a
// record, and its proposals are checked and logged. Nothing is carried out and
// nobody is asked to approve anything.
//
// The loop is Open Agent Runtime's. This file gives it the agent (one prompt,
// three read tools and submit_triage), starts one thread for the event, and
// turns what comes back into an outcome. The thread lives in memory and is
// deleted when the event is done: it holds alert text.

import { defineAgent, defineModel, definePrompt, defineTool, type Message, type ProviderUsage } from "@cintelisai/agent-spec";
import { Runtime } from "@cintelisai/agent-runtime";
import { z } from "zod";
import type { FalconEvent } from "./event.js";
import type { AlertFacts, FalconReader } from "./falcon.js";
import type { TriageModel } from "./model.js";
import { systemPrompt } from "./prompt.js";
import { needsHumanRecord, TriageRecord } from "./record.js";
import { alertForModel, READ_TOOLS, runReadTool, SUBMIT_TRIAGE, SUBMIT_TRIAGE_DESCRIPTION, type ToolCallLog } from "./tools.js";
import { checkProposals, type ProposalCheck, type ValidationPolicy } from "./validate.js";

/** How hard the model thinks, 0 to 100. The provider maps it to the model's own levels. */
export const REASONING_LEVEL = 70;

export interface TriageDeps {
  model: TriageModel;
  falcon: FalconReader;
  policy: ValidationPolicy;
  /** Model requests per event before it is handed to a person. */
  maxTurns?: number;
  /** Who the alerts belong to, in a few words, for the prompt. Set once for a deployment. */
  organisation?: string;
}

export interface TriageOutcome {
  eventId: string;
  status: "completed" | "needs_human";
  /** Why it went to a person, when it did. */
  reason: string | null;
  record: TriageRecord;
  checks: ProposalCheck[];
  toolCalls: ToolCallLog[];
  turns: number;
  /** The full exchange, kept in memory only; the audit log stores its hash. */
  transcript: Message[];
  /** costUsd is null when the model's price is not known. */
  usage: { inputTokens: number; outputTokens: number; cacheReadTokens: number; costUsd: number | null };
}

function firstMessage(trigger: AlertFacts): string {
  return [
    "Triage this Falcon alert. It is the triggering alert: its device_id and user_name are the only valid action targets.",
    "",
    JSON.stringify(alertForModel(trigger), null, 2),
  ].join("\n");
}

const AGENT = "triage";

/** The agent, for one event: its tools read through `falcon` and report into `toolCalls`. */
function agentPackage(deps: TriageDeps, maxTurns: number, toolCalls: ToolCallLog[], submit: (record: TriageRecord) => void) {
  const readTool = (name: keyof typeof READ_TOOLS) =>
    defineTool({
      description: READ_TOOLS[name].description,
      args: READ_TOOLS[name].args,
      execute: async (_state, args) => {
        const out = await runReadTool(deps.falcon, name, args);
        toolCalls.push(out.log);
        return out.isError ? { status: "error" as const, error: out.content } : { status: "success" as const, result: out.content };
      },
    });

  // The runtime checks the arguments against the schema first: a record that
  // does not fit goes back to the model as an error, and never reaches here.
  const submitTriage = defineTool({
    description: SUBMIT_TRIAGE_DESCRIPTION,
    args: TriageRecord,
    execute: async (state, record) => {
      submit(record);
      toolCalls.push({ tool: SUBMIT_TRIAGE, sourceIds: [], ok: true });
      await state.stopSession({ result: "submitted" });
      return { status: "success" as const, result: JSON.stringify({ accepted: true }) };
    },
  });

  const prompt = definePrompt({
    name: AGENT,
    toolDescription: "Triage one Falcon alert and hand back a record.",
    model: "triage_model",
    // The order and text never change at run time, so a provider can cache the prefix.
    tools: [...Object.keys(READ_TOOLS), SUBMIT_TRIAGE],
    toolChoice: "auto",
    reasoning: { level: REASONING_LEVEL },
    prompt: systemPrompt(deps.organisation),
  });
  const agent = defineAgent({
    name: AGENT,
    title: "SOC triage",
    description: "Triages one Falcon alert, read-only, and hands back a record.",
    sideA: { label: "Triage", prompt: AGENT, maxSteps: maxTurns },
    sideB: { label: "Event", human: true },
  });
  const model = defineModel({
    name: "triage_model",
    provider: deps.model.provider,
    model: deps.model.model,
    ...(deps.model.providerOptions ? { providerOptions: deps.model.providerOptions } : {}),
  });

  const tools = {
    ...Object.fromEntries((Object.keys(READ_TOOLS) as Array<keyof typeof READ_TOOLS>).map((name) => [name, async () => readTool(name)])),
    [SUBMIT_TRIAGE]: async () => submitTriage,
  };
  return {
    agents: { [AGENT]: async () => agent },
    prompts: { [AGENT]: async () => prompt },
    tools,
    models: { triage_model: async () => model },
    handlers: {},
    hooks: {},
    __meta: { packageId: "@cintelisai/soc-triage-agent", version: "0.1.0", entryAgents: [AGENT], description: agent.description },
  };
}

const finishOf = (message: Message | undefined): string | null => {
  const metadata = message?.metadata as { finish_reason?: unknown } | null | undefined;
  return typeof metadata?.finish_reason === "string" ? metadata.finish_reason : null;
};

export async function triage(event: FalconEvent, deps: TriageDeps): Promise<TriageOutcome> {
  const maxTurns = deps.maxTurns ?? 12;
  const toolCalls: ToolCallLog[] = [];
  const usage: TriageOutcome["usage"] = { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, costUsd: null };
  const transcript: Message[] = [];
  let turns = 0;

  const handOff = (reason: string): TriageOutcome => ({
    eventId: event.alertId,
    status: "needs_human",
    reason,
    record: needsHumanRecord(`Automatic triage did not finish: ${reason}.`),
    checks: [],
    toolCalls,
    turns,
    transcript,
    usage,
  });

  // The triggering alert is fetched by our code, not chosen by the model.
  let trigger: AlertFacts | null;
  try {
    trigger = await deps.falcon.getAlert(event.alertId);
  } catch {
    return handOff("the triggering alert could not be read from Falcon");
  }
  if (!trigger) return handOff("the triggering alert was not found in Falcon");
  toolCalls.push({ tool: "fetch_trigger", sourceIds: [trigger.compositeId], ok: true });

  let submitted: TriageRecord | null = null;
  const pack = agentPackage(deps, maxTurns, toolCalls, (record) => {
    // The first record stands. A second call in the same step changes nothing.
    submitted ??= record;
  });
  const runtime = new Runtime({ packages: [pack], env: deps.model.env ?? {} });
  const thread = await runtime.createThread(AGENT);

  const count = (step: ProviderUsage) => {
    turns += 1;
    usage.inputTokens += step.promptTokens;
    usage.outputTokens += step.completionTokens;
    const cached: unknown = step.cachedTokens;
    if (typeof cached === "number") usage.cacheReadTokens += cached;
    const cost: unknown = step.cost;
    if (typeof cost === "number") usage.costUsd = (usage.costUsd ?? 0) + cost;
  };

  let failure: unknown = null;
  try {
    const run = thread.send(firstMessage(trigger));
    // A failed run rejects `done`; it is read below, so it must not go unhandled here.
    run.done.catch(() => {});
    for await (const step of run) {
      if (step.type === "usage") count(step.usage);
      else if (step.type === "message") transcript.push(step.message);
      else if (step.type === "tool_call_done" && step.toolCall.function.name === SUBMIT_TRIAGE && step.result.status === "error") {
        toolCalls.push({ tool: SUBMIT_TRIAGE, sourceIds: [], ok: false });
      }
    }
    await run.done;
  } catch (error) {
    failure = error;
  } finally {
    await runtime.deleteThread(thread.id).catch(() => {});
  }

  // A record that arrived before a failure is still a record the model wrote in full.
  const record = submitted as TriageRecord | null;
  if (record) {
    return {
      eventId: event.alertId,
      status: "completed",
      reason: null,
      record,
      checks: checkProposals(record.proposed_actions, trigger, deps.policy),
      toolCalls,
      turns,
      transcript,
      usage,
    };
  }

  if (failure) {
    // The error's text can carry response detail, so it is not passed on.
    const message = failure instanceof Error ? failure.message : "";
    return handOff(/declined|guardrail/i.test(message) ? "the model declined this alert" : "the model call failed");
  }
  const finish = finishOf(transcript.findLast((message) => message.role === "assistant"));
  if (finish === "content_filter") return handOff("the model declined this alert");
  if (finish === "length") return handOff("the answer was cut off");
  if (turns >= maxTurns) return handOff(`no record after ${maxTurns} model requests`);
  return handOff("the model finished without a record");
}
