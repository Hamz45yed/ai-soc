import type { AiAssessment, AiVerdict, AlertDetail, Recommendation } from "@sable/shared";
import { localTriage, LOCAL_TRIAGE_ENGINE } from "./local.js";
import { remoteTriage, resolveRemoteConfig, type RemoteConfig } from "./remote.js";

const VERDICT_RISK: Record<AiVerdict, number> = {
  untriaged: -1,
  false_positive: 0,
  benign: 1,
  suspicious: 2,
  true_positive: 3,
};

/**
 * A remote model may raise risk or refine an assessment, but it must never
 * lower the verdict, confidence or protective actions established by the
 * deterministic local engine.
 */
export function applyLocalRiskFloor(local: AiAssessment, remote: AiAssessment): AiAssessment {
  const localRank = VERDICT_RISK[local.verdict];
  const remoteRank = VERDICT_RISK[remote.verdict];
  if (remoteRank < localRank) return { ...local };

  const merged: Recommendation[] = [];
  const seen = new Set<string>();
  for (const rec of [...(local.recommendations ?? []), ...(remote.recommendations ?? [])]) {
    const key = `${rec.kind}|${rec.target.trim().toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(rec);
  }
  return {
    ...remote,
    confidence: Math.max(Math.round(remote.confidence), Math.round(local.confidence)),
    recommendations: merged,
  };
}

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
        const local = localTriage(alert);
        try {
          const remote = await remoteTriage(config, alert);
          return applyLocalRiskFloor(local, remote);
        } catch (error) {
          console.warn(
            `[ai] remote triage failed for ${alert.id}; using local engine:`,
            error instanceof Error ? error.message : error,
          );
          return { ...local, engine: "local-fallback" };
        }
      }
      return localTriage(alert);
    },
  };
}
