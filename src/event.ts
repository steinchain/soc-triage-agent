// What ingest hands to triage: which alert, and when it arrived. Nothing a
// model wrote, and no alert text: triage reads the alert from Falcon itself.

import { z } from "zod";
import { isCompositeAlertId } from "./falcon.js";

export const FalconEvent = z.object({
  source: z.literal("falcon"),
  alertId: z.string().refine(isCompositeAlertId, "not a Falcon composite alert ID"),
  receivedAt: z.iso.datetime(),
});
export type FalconEvent = z.infer<typeof FalconEvent>;
