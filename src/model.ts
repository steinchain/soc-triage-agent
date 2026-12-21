// The model the agent runs on, and how it signs in.
//
// The agent calls Amazon Bedrock through Open Agent Runtime's Bedrock
// provider. Nothing here holds a key: requests are signed with AWS
// credentials the SDK finds (the task's role in AWS, an SSO profile by hand),
// optionally after assuming the agent's own Bedrock role in another account.

import { fromTemporaryCredentials } from "@aws-sdk/credential-providers";
import { bedrock } from "@cintelisai/agent-bedrock";
import type { ProviderFactory } from "@cintelisai/agent-spec";

export interface TriageModel {
  provider: ProviderFactory;
  /** The model's id at the provider: a Bedrock model id, or the ARN of an inference profile. */
  model: string;
  providerOptions?: Record<string, unknown>;
  /** Where the provider reads its settings from (AWS_REGION, AWS_PROFILE). */
  env?: Record<string, string | undefined>;
}

type Env = Record<string, string | undefined>;

/**
 * The model from the environment:
 *   TRIAGE_MODEL             required. A Bedrock model id, or an application inference profile's ARN.
 *   TRIAGE_BASE_MODEL        the model behind an application inference profile, such as global.zai.glm-5.3.
 *                            A profile's ARN does not name its model, so this says whose settings apply.
 *   TRIAGE_BEDROCK_ROLE_ARN  a role to assume for the calls (one in the account
 *                            where the model is enabled). Without it, the caller's own credentials are used.
 */
export function bedrockModel(env: Env): TriageModel {
  const model = env["TRIAGE_MODEL"];
  if (!model) throw new Error("TRIAGE_MODEL is not set");
  const baseModel = env["TRIAGE_BASE_MODEL"];
  const roleArn = env["TRIAGE_BEDROCK_ROLE_ARN"];

  let provider: ProviderFactory = bedrock;
  if (roleArn) {
    const region = env["AWS_REGION"];
    const credentials = fromTemporaryCredentials({
      params: { RoleArn: roleArn, RoleSessionName: "soc-triage", DurationSeconds: 3600 },
      ...(region ? { clientConfig: { region } } : {}),
    });
    const assumed = ((config: Parameters<typeof bedrock>[0]) => bedrock({ ...config, credentials })) as ProviderFactory;
    provider = Object.assign(assumed, { configSlots: bedrock.configSlots });
  }
  return { provider, model, ...(baseModel ? { providerOptions: { baseModel } } : {}), env };
}
