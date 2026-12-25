import type { ActionKind, AlertDetail, Recommendation, WazuhAgent } from "@sable/shared";
import type { Store } from "./db.js";
import { HttpError } from "./errors.js";
import { isProtectedTarget, type ProtectionConfig } from "./protection.js";
import { WazuhManagerClient } from "./wazuh/client.js";
import type { WazuhConfig } from "./wazuh/config.js";

const AUTOMATED_KINDS: ActionKind[] = ["isolate_host", "block_ip", "disable_user", "kill_process", "close_alert"];

function isIpv4(value: string): boolean {
  return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value.trim());
}

function isWindowsAgent(agent: WazuhAgent): boolean {
  const platform = (agent.os.platform ?? "").toLowerCase();
  const name = (agent.os.name ?? "").toLowerCase();
  return platform === "windows" || name.includes("windows");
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
  protection?: ProtectionConfig;
  /** Injectable for tests; resolves whether a target is on the never-block list. */
  isProtected?: (target: string) => Promise<boolean>;
}

/**
 * Record an analyst's decision on a proposed response action.
 *
 * The recommendation is atomically claimed (`pending` -> `executing`) before
 * any side effect, so two simultaneous approvals cannot both run. In demo mode
 * actions are only simulated. In live mode, Wazuh active response is called
 * only for mapped actions, the target IP is sent in `alert.data.srcip`, and
 * protected addresses (manager, gateway, DNS, admin, local host) are refused.
 */
export async function decideRecommendation(input: DecideInput): Promise<DecisionResult> {
  const { store, config, alertId, recId, decision, actor, protection } = input;
  const alert = store.getAlert(alertId);
  if (!alert) throw new HttpError(404, `Alert ${alertId} was not found`);
  const recommendation = alert.recommendations.find((item) => item.id === recId);
  if (!recommendation) throw new HttpError(404, `Action ${recId} was not found on ${alertId}`);
  if (recommendation.status !== "pending") {
    throw new HttpError(
      409,
      recommendation.status === "executing"
        ? `This action is already being processed (${recommendation.decidedBy ?? "another analyst"}).`
        : `This action was already ${recommendation.status}`,
    );
  }

  if (decision === "approve" && recommendation.kind === "block_ip") {
    const target = recommendation.target.trim();
    const protectedTarget = protection
      ? await isProtectedTarget(target, protection)
      : input.isProtected
        ? await input.isProtected(target)
        : false;
    if (protectedTarget) {
      throw new HttpError(
        409,
        `Blocking ${target} was refused: it is on the never-block list (manager, gateway, DNS, admin or local host address).`,
      );
    }
  }

  const now = new Date().toISOString();
  const base = { decidedAt: now, decidedBy: actor };

  if (decision === "reject") {
    const claimed = store.claimRecommendation(alertId, recId, actor);
    if (!claimed) throw new HttpError(404, `Action ${recId} was not found on ${alertId}`);
    if (!claimed.claimed) throw new HttpError(409, "This action is already being processed or was already decided.");
    const patch: Partial<Recommendation> = {
      ...base,
      status: "rejected",
      result: "Rejected by the analyst. No action was taken.",
    };
    const updated = store.updateRecommendation(alertId, recId, patch)!;
    return { ...updated, message: `Rejected: ${recommendation.title}` };
  }

  if (!config.live) {
    const claimed = store.claimRecommendation(alertId, recId, actor);
    if (!claimed) throw new HttpError(404, `Action ${recId} was not found on ${alertId}`);
    if (!claimed.claimed) throw new HttpError(409, "This action is already being processed or was already decided.");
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

  // Live mode validation happens before claiming so refused/offline actions
  // stay pending for the analyst instead of being marked failed.
  if (recommendation.kind === "block_ip" && !isIpv4(recommendation.target)) {
    return approveManual(
      store,
      alertId,
      recId,
      actor,
      recommendation,
      "Approved. Automatic Wazuh active response only supports IPv4 addresses; block this indicator with the network or DNS team.",
    );
  }
  if (
    recommendation.kind === "block_ip" &&
    !config.activeResponse.blockCommand &&
    !config.activeResponse.windowsBlockCommand
  ) {
    return approveManual(
      store,
      alertId,
      recId,
      actor,
      recommendation,
      "Approved. No block command is configured (WAZUH_AR_BLOCK_COMMAND); complete the block manually.",
    );
  }
  if (recommendation.kind === "isolate_host" && !config.activeResponse.isolateCommand) {
    return approveManual(
      store,
      alertId,
      recId,
      actor,
      recommendation,
      "Approved. Host isolation needs a custom active-response script configured in ossec.conf and named in WAZUH_AR_ISOLATE_COMMAND; complete the isolation manually.",
    );
  }
  if (recommendation.kind !== "block_ip" && recommendation.kind !== "isolate_host") {
    return approveManual(
      store,
      alertId,
      recId,
      actor,
      recommendation,
      "Approved. No automated Wazuh active response is mapped for this action — complete this step manually in the console.",
    );
  }

  const agents = store.listAgents();
  const agent = agents.find((item) => item.name === alert.agentName);
  if (!agent) {
    return failBeforeDispatch(
      store,
      alertId,
      recId,
      actor,
      recommendation,
      `Could not dispatch: no Wazuh agent named ${alert.agentName} was found.`,
    );
  }
  if (agent.status !== "connected") {
    return failBeforeDispatch(
      store,
      alertId,
      recId,
      actor,
      recommendation,
      `Could not dispatch: agent ${agent.name} is ${agent.status}, so Wazuh active response would not reach it.`,
    );
  }
  const blockCommand = recommendation.kind === "block_ip" ? blockCommandFor(agent, config) : null;
  if (recommendation.kind === "block_ip" && !blockCommand) {
    return approveManual(
      store,
      alertId,
      recId,
      actor,
      recommendation,
      "Approved. No block command is configured for this agent OS; complete the block manually.",
    );
  }

  const claimed = store.claimRecommendation(alertId, recId, actor);
  if (!claimed) throw new HttpError(404, `Action ${recId} was not found on ${alertId}`);
  if (!claimed.claimed) throw new HttpError(409, "This action is already being processed or was already decided.");

  const client = new WazuhManagerClient(config);
  const timeout = String(config.activeResponse.timeoutSeconds);
  try {
    const response =
      recommendation.kind === "block_ip"
        ? await client.activeResponse(agent.id, blockCommand!, {
            srcip: recommendation.target.trim(),
          })
        : await client.activeResponse(agent.id, config.activeResponse.isolateCommand!, {
            arguments: [agent.id, timeout],
          });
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

export function blockCommandFor(agent: WazuhAgent, config: WazuhConfig): string | null {
  return isWindowsAgent(agent) ? config.activeResponse.windowsBlockCommand : config.activeResponse.blockCommand;
}

function approveManual(
  store: Store,
  alertId: string,
  recId: string,
  actor: string,
  recommendation: Recommendation,
  result: string,
): DecisionResult {
  const claimed = store.claimRecommendation(alertId, recId, actor);
  if (!claimed) throw new HttpError(404, `Action ${recId} was not found on ${alertId}`);
  if (!claimed.claimed) throw new HttpError(409, "This action is already being processed or was already decided.");
  const now = new Date().toISOString();
  const updated = store.updateRecommendation(alertId, recId, {
    decidedAt: now,
    decidedBy: actor,
    status: "approved",
    result,
  })!;
  return { ...updated, message: `Approved (manual follow-through): ${recommendation.title}` };
}

function failBeforeDispatch(
  store: Store,
  alertId: string,
  recId: string,
  actor: string,
  recommendation: Recommendation,
  result: string,
): DecisionResult {
  // Mark the action failed with the logged-in actor without calling Wazuh.
  const claimed = store.claimRecommendation(alertId, recId, actor);
  if (!claimed) throw new HttpError(404, `Action ${recId} was not found on ${alertId}`);
  if (!claimed.claimed) throw new HttpError(409, "This action is already being processed or was already decided.");
  const now = new Date().toISOString();
  const updated = store.updateRecommendation(alertId, recId, {
    decidedAt: now,
    decidedBy: actor,
    status: "failed",
    result: result.slice(0, 480),
  })!;
  return { ...updated, message: `Failed: ${recommendation.title}` };
}
