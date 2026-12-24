import type { AiAssessment, AlertDetail } from "@sable/shared";
import { localTriage, LOCAL_TRIAGE_ENGINE } from "./local.js";
import { remoteTriage, resolveRemoteConfig, type RemoteConfig } from "./remote.js";

export interface AiEngineStatus {
  engine: "remote" | "local";
  provider: string;
  model: string;
  live: boolean;
}

export interface AiEngine {
  status: AiEngineStatus;
  config: RemoteConfig | null;
  triage(alert: AlertDetail): Promise<AiAssessment>;
}

function providerLabel(baseUrl: string): string {
  try {
    return new URL(baseUrl).hostname;
  } catch {
    return "OpenAI-compatible";
  }
}

export function createAiEngine(env: Record<string, string | undefined> = process.env): AiEngine {
  const config = resolveRemoteConfig(env);
  const status: AiEngineStatus = config
    ? {
        engine: "remote",
        provider: providerLabel(config.baseUrl),
        model: config.model,
        live: true,
      }
    : {
        engine: "local",
        provider: "Local rule engine",
        model: LOCAL_TRIAGE_ENGINE,
        live: false,
      };

  return {
    status,
    config,
    async triage(alert: AlertDetail): Promise<AiAssessment> {
      if (config) {
        try {
          return await remoteTriage(config, alert);
        } catch (error) {
          console.warn(
            `[ai] remote triage failed for ${alert.id}; using local engine:`,
            error instanceof Error ? error.message : error,
          );
          return { ...localTriage(alert), engine: "local-fallback" };
        }
      }
      return localTriage(alert);
    },
  };
}
