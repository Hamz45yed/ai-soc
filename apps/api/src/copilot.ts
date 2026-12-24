import type { ChatMessage, CopilotCitation, CopilotReply } from "@sable/shared";
import { buildCopilotContext, contextForModel } from "./ai/context.js";
import type { AiEngine } from "./ai/engine.js";
import { localCopilot } from "./ai/local-copilot.js";
import { remoteChat } from "./ai/remote.js";
import type { Store } from "./db.js";

export interface CopilotRequest {
  store: Store;
  ai: AiEngine;
  mode: "demo" | "live";
  message: string;
  history: ChatMessage[];
  focusAlertId?: string | null;
  focusInvestigationId?: string | null;
}

export async function generateCopilotReply(request: CopilotRequest): Promise<CopilotReply> {
  const { store, ai, mode, message, history } = request;

  const upper = message.toUpperCase();
  const mentionedAlert = /\bALT-\d+\b/.exec(upper)?.[0] ?? null;
  const mentionedCase = /\bINV-\d+\b/.exec(upper)?.[0] ?? null;

  const focusAlertId =
    request.focusAlertId && store.getAlert(request.focusAlertId)
      ? request.focusAlertId
      : mentionedAlert && store.getAlert(mentionedAlert)
        ? mentionedAlert
        : null;
  const focusInvestigationId =
    request.focusInvestigationId && store.getInvestigation(request.focusInvestigationId)
      ? request.focusInvestigationId
      : mentionedCase && store.getInvestigation(mentionedCase)
        ? mentionedCase
        : null;

  const context = buildCopilotContext(store, { mode, focusAlertId, focusInvestigationId });

  if (ai.config) {
    try {
      const content = await remoteChat(ai.config, {
        message,
        context: JSON.stringify(contextForModel(context)),
        history,
      });
      const alertIds = new Map(context.alertBriefs.map((alert) => [alert.id, alert.title]));
      const caseIds = new Map(context.investigations.map((item) => [item.id, item.title]));
      const citations: CopilotCitation[] = [];
      const seen = new Set<string>();
      for (const match of content.matchAll(/\b(ALT-\d+|INV-\d+)\b/g)) {
        const id = match[1];
        const key = id.startsWith("ALT-") ? `a:${id}` : `c:${id}`;
        if (seen.has(key)) continue;
        if (id.startsWith("ALT-") && alertIds.has(id)) {
          seen.add(key);
          citations.push({ type: "alert", id, label: alertIds.get(id)! });
        } else if (id.startsWith("INV-") && caseIds.has(id)) {
          seen.add(key);
          citations.push({ type: "investigation", id, label: caseIds.get(id)! });
        }
      }
      return {
        content,
        citations: citations.slice(0, 8),
        engine: `${ai.status.provider} · ${ai.status.model}`,
      };
    } catch (error) {
      console.warn(
        "[copilot] remote chat failed; using local copilot:",
        error instanceof Error ? error.message : error,
      );
      const fallback = localCopilot(store, context, message);
      return { ...fallback, engine: "sable-local-copilot (fallback)" };
    }
  }

  const reply = localCopilot(store, context, message);
  return { content: reply.content, citations: reply.citations, engine: reply.engine };
}
