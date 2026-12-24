import type { ActionKind, AlertDetail, Recommendation } from "@sable/shared";
import type { Store } from "./db.js";
import { HttpError } from "./errors.js";
import { WazuhManagerClient } from "./wazuh/client.js";
import type { WazuhConfig } from "./wazuh/config.js";

const AUTOMATED_KINDS: ActionKind[] = ["isolate_host", "block_ip", "disable_user", "kill_process", "close_alert"];

function isIpv4(value: string): boolean {
  return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value.trim());
}

export interface DecisionResult {
  alert: AlertDetail;
  recommendation: Recommendation;
  message: string;
}

export interface DecideInput {
  store: Store;
  config: WazuhConfig;
  alertId: string;
  recId: string;
  decision: "approve" | "reject";
  actor: string;
}

/**
 * Record an analyst's decision on a proposed response action. In demo mode the
 * action is only simulated. In live mode, Wazuh active response is called only
 * for the actions that are explicitly mapped (IPv4 block and, when configured,
 * host isolation). Everything else is recorded as an approved manual step.
 */
export async function decideRecommendation(input: DecideInput): Promise<DecisionResult> {
  const { store, config, alertId, recId, decision, actor } = input;
  const alert = store.getAlert(alertId);
  if (!alert) throw new HttpError(404, `Alert ${alertId} was not found`);
  const recommendation = alert.recommendations.find((item) => item.id === recId);
  if (!recommendation) throw new HttpError(404, `Action ${recId} was not found on ${alertId}`);
  if (recommendation.status !== "pending") {
    throw new HttpError(409, `This action was already ${recommendation.status}`);
  }

  const now = new Date().toISOString();
  const base = { decidedAt: now, decidedBy: actor };

  if (decision === "reject") {
    const patch: Partial<Recommendation> = {
      ...base,
      status: "rejected",
      result: "Rejected by the analyst. No action was taken.",
    };
    const updated = store.updateRecommendation(alertId, recId, patch)!;
    return { ...updated, message: `Rejected: ${recommendation.title}` };
  }

  if (!config.live) {
    const automated = AUTOMATED_KINDS.includes(recommendation.kind);
    const patch: Partial<Recommendation> = automated
      ? {
          ...base,
          status: "executed",
          result: "Simulated in demo mode — no host, account or network changes were made.",
        }
      : {
          ...base,
          status: "approved",
          result: "Approved. Demo mode does not execute this step automatically; complete it manually in a real deployment.",
        };
    const updated = store.updateRecommendation(alertId, recId, patch)!;
    return { ...updated, message: `${automated ? "Simulated" : "Approved"}: ${recommendation.title}` };
  }

  // Live mode: only explicitly safe, mapped actions are dispatched automatically.
  const manual = (result: string) => {
    const updated = store.updateRecommendation(alertId, recId, { ...base, status: "approved", result })!;
    return { ...updated, message: `Approved (manual follow-through): ${recommendation.title}` };
  };

  if (recommendation.kind === "block_ip") {
    if (!isIpv4(recommendation.target)) {
      return manual("Approved. Automatic Wazuh active response only supports IPv4 addresses; block this indicator with the network or DNS team.");
    }
    if (!config.activeResponse.blockCommand) {
      return manual("Approved. No block command is configured (WAZUH_AR_BLOCK_COMMAND); complete the block manually.");
    }
  } else if (recommendation.kind === "isolate_host") {
    if (!config.activeResponse.isolateCommand) {
      return manual("Approved. Host isolation needs a custom active-response script configured in ossec.conf and named in WAZUH_AR_ISOLATE_COMMAND; complete the isolation manually.");
    }
  } else {
    return manual("Approved. No automated Wazuh active response is mapped for this action — complete this step manually in the console.");
  }

  const agent = store.listAgents().find((item) => item.name === alert.agentName);
  if (!agent) {
    const updated = store.updateRecommendation(alertId, recId, {
      ...base,
      status: "failed",
      result: `Could not dispatch: no Wazuh agent named ${alert.agentName} was found.`,
    })!;
    return { ...updated, message: `Failed: ${recommendation.title}` };
  }

  const client = new WazuhManagerClient(config);
  const timeout = String(config.activeResponse.timeoutSeconds);
  try {
    const response =
      recommendation.kind === "block_ip"
        ? await client.activeResponse(agent.id, config.activeResponse.blockCommand!, [recommendation.target.trim(), timeout])
        : await client.activeResponse(agent.id, config.activeResponse.isolateCommand!, [agent.id, timeout]);
    const updated = store.updateRecommendation(alertId, recId, {
      ...base,
      status: "executed",
      result: `Wazuh active response dispatched to ${agent.name} (agent ${agent.id}): ${response.message}`.slice(0, 480),
    })!;
    return { ...updated, message: `Executed via Wazuh: ${recommendation.title}` };
  } catch (error) {
    const detail = error instanceof Error ? error.message : "Unknown error";
    const updated = store.updateRecommendation(alertId, recId, {
      ...base,
      status: "failed",
      result: `Wazuh active response failed: ${detail}`.slice(0, 480),
    })!;
    return { ...updated, message: `Wazuh rejected the action: ${detail}` };
  }
}
