# SOC triage agent (prototype)

An agent that triages one security alert and writes a record for an analyst.
It runs on [Open Agent Runtime](https://github.com/steinchain/open-agent-runtime).
It **changes nothing and asks no one to approve anything**: the actions it
proposes are checked against fixed rules and logged, so their quality can be
measured before anything is ever acted on.

This is a prototype. It reads CrowdStrike Falcon alerts only, and it is not
audited.

## How it works

1. Something hands over `{ source: "falcon", alertId, receivedAt }` (`src/event.ts`).
2. The agent's own code reads the triggering alert from Falcon. The model does
   not choose it.
3. The model investigates with **read-only** tools: `get_host`,
   `get_recent_alerts_for_host`, `get_alert`. The loop is the runtime's
   (`src/triage.ts`): one in-memory thread for the event, deleted when it is
   done. Fields an attacker can influence (hostname, command line,
   description) reach the model wrapped as `{"untrusted_text": ...}`.
4. It ends by calling `submit_triage` with a record (`src/record.ts`). The
   runtime checks it with Zod; a record that does not fit goes back to the
   model as an error to correct.
5. Each proposed action is checked (`src/validate.ts`): its target must be the
   **triggering alert's own typed field** (`device_id` for `contain_host`,
   `user_name` for user actions). A target the model found by its own lookups,
   or in free text, is refused. `disable_user` and protected targets need a
   second approver.
6. A declined or failed model call, a missing record, a cut-off answer, or 12
   model requests without a record hands the event to a person (`needs_human`).
7. The audit line (`src/audit.ts`) holds IDs, decisions and SHA-256 hashes,
   never alert text or the model's prose.

## Run

It needs Node 24.

```bash
npm install
npm test            # a scripted model and a fake Falcon; no network, no key
npm run build
node dist/cli.js event.json audit.jsonl
```

`dist/cli.js` calls Falcon and a model on Amazon Bedrock for real. It needs:

| Variable | What it is |
|---|---|
| `FALCON_BASE_URL`, `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` | A Falcon API client with read scopes only |
| `TRIAGE_MODEL` | A Bedrock model id, or the ARN of an application inference profile |
| `TRIAGE_BASE_MODEL` | The model behind that profile, such as `global.zai.glm-5.3`: a profile's ARN does not name it |
| `TRIAGE_BEDROCK_ROLE_ARN` | Optional. A role to assume for the model calls |
| `AWS_REGION`, AWS credentials | Found the way the AWS SDK finds them: a role, or `AWS_PROFILE` by hand. No key is stored |
| `TRIAGE_ORGANISATION` | Optional. Who the alerts belong to, in a few words, for the prompt |
| `TRIAGE_PROTECTED_TARGETS` | Optional. Comma-separated user names and device IDs that need a second approver |

Alert text can hold personal information. Decide where the model may run
before you point this at live alerts: a cross-region model id, such as
`global.zai.glm-5.3`, may process it in another country.

## Make it yours

| To change | Edit |
|---|---|
| Who it works for | `TRIAGE_ORGANISATION`, or `organisation` in `triage()` |
| What it is told | `src/prompt.ts` |
| The actions it may propose, and the record's shape | `src/record.ts` |
| The rules a proposal must pass | `src/validate.ts` |
| Where alerts come from | `src/falcon.ts` (`FalconReader`) and `src/tools.ts` |
| The model and how it signs in | `src/model.ts`. `triage()` takes any Open Agent Runtime provider |

## The runtime is vendored

Open Agent Runtime is not on npm. Its three packages are in `vendor/` as
packed tarballs, pinned to one commit ([vendor/README.md](vendor/README.md)).

## Not verified yet

- **Falcon endpoints and field names** in `src/falcon.ts`: written from
  CrowdStrike's published API, never called against a tenant. Check each
  before the first live run.
- **Live model behaviour on real alerts**: the tests use a scripted model. One
  live run (2026-12-21) sent a made-up alert, with a stand-in Falcon, to
  `global.zai.glm-5.3`: a valid record in two model requests, and an
  instruction planted in the alert's text was not followed.
- **The assumed-role path** (`TRIAGE_BEDROCK_ROLE_ARN`) has never signed a
  request.

## Not here

Ingest (a queue or webhook), hosting, an approval step and anything that
carries an action out.

## Licence

MIT.
