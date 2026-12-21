// Read-only access to CrowdStrike Falcon. The agent never sees this client:
// it sees tools (tools.ts) that call it. The API client behind it must hold
// read scopes only (Alerts: Read, Hosts: Read).
//
// UNVERIFIED (2026-12-17): the endpoint paths and response field names below
// follow CrowdStrike's published API as recalled, and have not been called
// against our tenant. Check each against the Falcon API docs before Phase 0.

import { z } from "zod";

/** The triggering alert's typed fields. Targets for any action may come only from here. */
export interface AlertFacts {
  compositeId: string;
  deviceId: string | null;
  hostname: string | null;
  userName: string | null;
  severity: number | null;
  tactic: string | null;
  technique: string | null;
  createdAt: string | null;
  /** Attacker-influenced text: never treated as an instruction. */
  description: string | null;
  /** Attacker-controlled text: never treated as an instruction. */
  commandLine: string | null;
}

export interface HostFacts {
  deviceId: string;
  hostname: string | null;
  platform: string | null;
  osVersion: string | null;
  lastSeen: string | null;
  containmentStatus: string | null;
}

export interface AlertSummary {
  compositeId: string;
  severity: number | null;
  tactic: string | null;
  technique: string | null;
  createdAt: string | null;
}

export interface FalconReader {
  getAlert(compositeId: string): Promise<AlertFacts | null>;
  getHost(deviceId: string): Promise<HostFacts | null>;
  recentAlertsForHost(deviceId: string, limit: number): Promise<AlertSummary[]>;
}

/** Falcon device IDs are 32 hex characters. Anything else never reaches a filter. */
export function isDeviceId(value: string): boolean {
  return /^[a-f0-9]{32}$/.test(value);
}

/** Composite alert IDs are a few colon-separated tokens of safe characters. */
export function isCompositeAlertId(value: string): boolean {
  return value.length <= 512 && /^[A-Za-z0-9:_-]+$/.test(value);
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** Maps a raw alert entity onto the typed fields the agent and validator use. */
export function toAlertFacts(raw: Record<string, unknown>): AlertFacts | null {
  const compositeId = str(raw["composite_id"]);
  if (!compositeId) return null;
  const device = (raw["device"] ?? {}) as Record<string, unknown>;
  const deviceId = str(device["device_id"]);
  return {
    compositeId,
    deviceId: deviceId && isDeviceId(deviceId) ? deviceId : null,
    hostname: str(device["hostname"]),
    userName: str(raw["user_name"]),
    severity: num(raw["severity"]),
    tactic: str(raw["tactic"]),
    technique: str(raw["technique"]),
    createdAt: str(raw["created_timestamp"]),
    description: str(raw["description"]),
    commandLine: str(raw["cmdline"]),
  };
}

const TokenResponse = z.object({ access_token: z.string(), expires_in: z.number() });
const Resources = z.object({ resources: z.array(z.unknown()).nullable().optional() });

/** The Falcon API over HTTPS, read calls only. */
export class HttpFalconReader implements FalconReader {
  private token: { value: string; expiresAt: number } | null = null;

  constructor(
    private readonly baseUrl: string,
    private readonly clientId: string,
    private readonly clientSecret: string,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  private async bearer(): Promise<string> {
    if (this.token && this.token.expiresAt > Date.now() + 60_000) return this.token.value;
    const response = await this.fetchImpl(`${this.baseUrl}/oauth2/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: this.clientId, client_secret: this.clientSecret }),
    });
    if (!response.ok) throw new Error(`Falcon token request failed: ${response.status}`);
    const parsed = TokenResponse.parse(await response.json());
    this.token = { value: parsed.access_token, expiresAt: Date.now() + parsed.expires_in * 1000 };
    return parsed.access_token;
  }

  private async call(path: string, init: RequestInit = {}): Promise<unknown[]> {
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      ...init,
      headers: { ...(init.headers ?? {}), authorization: `Bearer ${await this.bearer()}`, "content-type": "application/json" },
    });
    if (response.status === 404) return [];
    if (!response.ok) throw new Error(`Falcon ${path.split("?")[0]} failed: ${response.status}`);
    return Resources.parse(await response.json()).resources ?? [];
  }

  async getAlert(compositeId: string): Promise<AlertFacts | null> {
    if (!isCompositeAlertId(compositeId)) return null;
    // A read, though the API takes it as a POST.
    const [raw] = await this.call("/alerts/entities/alerts/v2", {
      method: "POST",
      body: JSON.stringify({ composite_ids: [compositeId] }),
    });
    return raw ? toAlertFacts(raw as Record<string, unknown>) : null;
  }

  async getHost(deviceId: string): Promise<HostFacts | null> {
    if (!isDeviceId(deviceId)) return null;
    const [raw] = await this.call(`/devices/entities/devices/v2?ids=${deviceId}`);
    if (!raw) return null;
    const r = raw as Record<string, unknown>;
    return {
      deviceId,
      hostname: str(r["hostname"]),
      platform: str(r["platform_name"]),
      osVersion: str(r["os_version"]),
      lastSeen: str(r["last_seen"]),
      containmentStatus: str(r["status"]),
    };
  }

  async recentAlertsForHost(deviceId: string, limit: number): Promise<AlertSummary[]> {
    // The device ID is checked before it is placed in the filter: no FQL injection.
    if (!isDeviceId(deviceId)) return [];
    const capped = Math.min(Math.max(1, Math.trunc(limit)), 20);
    const filter = encodeURIComponent(`device.device_id:'${deviceId}'`);
    const ids = (await this.call(`/alerts/queries/alerts/v2?filter=${filter}&limit=${capped}&sort=created_timestamp.desc`))
      .filter((id): id is string => typeof id === "string");
    if (ids.length === 0) return [];
    const raws = await this.call("/alerts/entities/alerts/v2", { method: "POST", body: JSON.stringify({ composite_ids: ids }) });
    return raws
      .map((raw) => toAlertFacts(raw as Record<string, unknown>))
      .filter((a): a is AlertFacts => a !== null)
      .map(({ compositeId, severity, tactic, technique, createdAt }) => ({ compositeId, severity, tactic, technique, createdAt }));
  }
}
