import type { ChatMessage } from "@sable/shared";
import {
  AlertCircle,
  ArrowUp,
  FolderKanban,
  FolderSearch,
  Plus,
  Radar,
  RadioTower,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  useEffect,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Markdown } from "../components/Markdown";
import { api } from "../lib/api";
import { cn, prefersReducedMotion, relativeTime } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { useWorkspace } from "../state/WorkspaceContext";

const SUGGESTIONS = [
  {
    icon: Radar,
    label: "What needs my attention right now?",
    hint: "Triage the queue",
  },
  {
    icon: ShieldAlert,
    label: "Walk me through ALT-7001",
    hint: "Explain an alert",
  },
  {
    icon: FolderKanban,
    label: "Summarize the finance workstation case",
    hint: "Case brief",
  },
  {
    icon: RadioTower,
    label: "How healthy is my Wazuh fleet?",
    hint: "Fleet check",
  },
];

const RAIL_PROMPTS = [
  "What needs my attention right now?",
  "Summarize all active investigations",
  "Walk me through ALT-7002",
  "How healthy is my Wazuh fleet?",
];

function engineLabel(engine: string | undefined): string {
  if (!engine) return "Sable";
  if (engine.includes("fallback")) return "Local fallback";
  if (engine.startsWith("sable-local")) return "Local engine";
  return engine;
}

function localId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

export function Copilot() {
  const { status, version } = useWorkspace();
  const [searchParams, setSearchParams] = useSearchParams();
  const alertContext = searchParams.get("alert");
  const caseContext = searchParams.get("case");
  const queryPrompt = searchParams.get("q");
  const hasContext = Boolean(alertContext || caseContext || queryPrompt);

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [booting, setBooting] = useState(hasContext);
  const [error, setError] = useState<string | null>(null);
  const [lastFailed, setLastFailed] = useState<string | null>(null);
  const casesRes = useAsync((signal) => api.listInvestigations(signal), [version]);
  const totalCases = casesRes.data?.length ?? null;
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const initialSent = useRef(false);

  useEffect(() => {
    const scroller = scrollRef.current;
    if (!scroller) return;
    const reduce = prefersReducedMotion();
    const last = messages[messages.length - 1];
    if (last && last.role === "assistant") {
      // Long answers should be read from the top, so align the newest reply's
      // start with the top of the scroll area instead of jumping to the end.
      const node = document.getElementById(`msg-${last.id}`);
      if (node) {
        const scrollerRect = scroller.getBoundingClientRect();
        const nodeRect = node.getBoundingClientRect();
        const top = scroller.scrollTop + (nodeRect.top - scrollerRect.top) - 12;
        scroller.scrollTo({ top: Math.max(0, top), behavior: reduce ? "auto" : "smooth" });
        return;
      }
    }
    scroller.scrollTo({ top: scroller.scrollHeight, behavior: reduce ? "auto" : "smooth" });
  }, [messages, sending, error]);

  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 140)}px`;
  }, [input]);

  const sendMessage = async (raw: string, options: { skipUserAppend?: boolean } = {}) => {
    const text = raw.trim();
    if (!text || sending) return;
    setError(null);
    setInput("");
    if (!options.skipUserAppend) {
      const optimistic: ChatMessage = {
        id: localId("local-user"),
        role: "user",
        content: text,
        citations: [],
        createdAt: new Date().toISOString(),
      };
      setMessages((previous) => [...previous, optimistic]);
    }
    setSending(true);
    setLastFailed(text);
    try {
      const response = await api.chat({
        message: text,
        conversationId,
        contextAlertId: alertContext,
        contextInvestigationId: caseContext,
      });
      setConversationId(response.conversationId);
      setMessages((previous) => [...previous, response.message]);
      setLastFailed(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sable couldn't answer that just now.");
    } finally {
      setSending(false);
      setBooting(false);
      window.setTimeout(() => inputRef.current?.focus(), 30);
    }
  };

  useEffect(() => {
    if (initialSent.current) return;
    if (!hasContext) {
      setBooting(false);
      return;
    }
    initialSent.current = true;
    const prompt =
      queryPrompt ||
      (alertContext
        ? `Walk me through ${alertContext} and what I should do next.`
        : `Give me the case brief for ${caseContext} and tell me what to do next.`);
    void sendMessage(prompt);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const newChat = () => {
    if (sending) return;
    setMessages([]);
    setConversationId(null);
    setError(null);
    setLastFailed(null);
    setInput("");
    setBooting(false);
    if (hasContext) setSearchParams({}, { replace: true });
    window.setTimeout(() => inputRef.current?.focus(), 30);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void sendMessage(input);
    }
  };

  const totalAlerts = status?.counts.alerts;
  const focusLabel = alertContext ?? caseContext;

  return (
    <div className="copilot-page">
      <header className="page-head copilot-head">
        <div>
          <h1>Copilot</h1>
          <p className="page-head__sub">
            Ask about an alert, a case or the Wazuh fleet. Every answer is grounded in this workspace and cites its
            sources.
          </p>
        </div>
        <div className="page-head__actions">
          {focusLabel ? (
            <span className="context-chip">
              <Sparkles size={13} aria-hidden="true" />
              Focused on <span className="mono">{focusLabel}</span>
            </span>
          ) : null}
          <button type="button" className="btn btn--secondary btn--sm" onClick={newChat} disabled={sending || (messages.length === 0 && !hasContext)}>
            <Plus size={15} aria-hidden="true" />
            New chat
          </button>
        </div>
      </header>

      <div className="copilot-layout">
        <section className="panel chat-panel" aria-label="Conversation with Sable">
          <div className="chat-scroll" ref={scrollRef} aria-live="polite">
            {messages.length === 0 && !booting ? (
              <div className="chat-empty">
                <span className="ai-orb ai-orb--xl" aria-hidden="true">
                  <Sparkles size={24} />
                </span>
                <h2>What are we looking into?</h2>
                <p>
                  I can see {totalAlerts ?? "your"} alerts, {totalCases ?? "your"} investigations and{" "}
                  {status?.counts.agentsConnected ?? "your"} connected Wazuh agents. Pick a starting point or ask your own
                  question below.
                </p>
                <div className="chat-suggestions">
                  {SUGGESTIONS.map((suggestion) => {
                    const Icon = suggestion.icon;
                    return (
                      <button
                        key={suggestion.label}
                        type="button"
                        className="suggestion-card"
                        onClick={() => void sendMessage(suggestion.label)}
                      >
                        <span className="suggestion-card__icon" aria-hidden="true">
                          <Icon size={17} />
                        </span>
                        <span className="suggestion-card__text">
                          <strong>{suggestion.label}</strong>
                          <span>{suggestion.hint}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ) : null}

            {messages.length === 0 && booting ? (
              <div className="chat-booting">
                <span className="ai-orb ai-orb--xl" aria-hidden="true">
                  <Sparkles size={24} />
                </span>
                <p>Opening the context…</p>
              </div>
            ) : null}

            {messages.length > 0 ? (
              <div className="chat-thread">
                {messages.map((message) =>
                  message.role === "user" ? (
                    <div key={message.id} className="msg msg--user">
                      <div className="msg__user-bubble">{message.content}</div>
                    </div>
                  ) : (
                    <div key={message.id} id={`msg-${message.id}`} className="msg msg--assistant">
                      <span className="ai-orb msg__avatar" aria-hidden="true">
                        <Sparkles size={14} />
                      </span>
                      <div className="msg__body">
                        <div className="msg__meta">
                          <span className="msg__name">Sable</span>
                          <span className="msg__engine">{engineLabel(message.engine)}</span>
                        </div>
                        <Markdown className="msg__content">{message.content}</Markdown>
                        {message.citations.length > 0 ? (
                          <div className="msg__citations" aria-label="Sources cited in this answer">
                            <span className="msg__citations-label">Sources</span>
                            {message.citations.map((citation) => (
                              <Link
                                key={`${citation.type}-${citation.id}`}
                                to={citation.type === "alert" ? `/alerts/${citation.id}` : `/investigations/${citation.id}`}
                                className="citation-chip"
                                title={`${citation.id} · ${citation.label}`}
                              >
                                {citation.type === "alert" ? (
                                  <ShieldAlert size={13} aria-hidden="true" />
                                ) : (
                                  <FolderKanban size={13} aria-hidden="true" />
                                )}
                                <span className="citation-chip__id mono">{citation.id}</span>
                                <span className="citation-chip__label">{citation.label}</span>
                              </Link>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    </div>
                  ),
                )}

                {sending ? (
                  <div className="msg msg--assistant">
                    <span className="ai-orb msg__avatar" aria-hidden="true">
                      <Sparkles size={14} />
                    </span>
                    <div className="msg__body">
                      <div className="msg__meta">
                        <span className="msg__name">Sable</span>
                      </div>
                      <div className="typing" role="status" aria-label="Sable is reading the workspace">
                        <span className="typing__dots" aria-hidden="true">
                          <i />
                          <i />
                          <i />
                        </span>
                        <span>
                          {totalAlerts != null && totalCases != null
                            ? `Reading ${totalAlerts} alerts and ${totalCases} investigations…`
                            : "Reading your workspace…"}
                        </span>
                      </div>
                    </div>
                  </div>
                ) : null}

                {error ? (
                  <div className="chat-error" role="alert">
                    <AlertCircle size={18} aria-hidden="true" />
                    <div className="chat-error__text">
                      <strong>Sable couldn't answer that</strong>
                      <p>{error}</p>
                    </div>
                    {lastFailed ? (
                      <button
                        type="button"
                        className="btn btn--secondary btn--sm"
                        onClick={() => void sendMessage(lastFailed, { skipUserAppend: true })}
                        disabled={sending}
                      >
                        <RotateCcw size={14} aria-hidden="true" />
                        Retry
                      </button>
                    ) : null}
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>

          <form
            className="composer"
            onSubmit={(event) => {
              event.preventDefault();
              void sendMessage(input);
            }}
          >
            <div className="composer__box">
              <textarea
                ref={inputRef}
                className="composer__input"
                value={input}
                onChange={(event) => setInput(event.target.value)}
                onKeyDown={handleKeyDown}
                placeholder={booting ? "Opening context…" : "Ask about an alert, case or host…"}
                rows={1}
                aria-label="Message Sable"
                disabled={booting}
              />
              <button
                type="submit"
                className="btn btn--primary composer__send"
                disabled={sending || !input.trim() || booting}
                aria-label="Send message"
              >
                <ArrowUp size={16} aria-hidden="true" />
                <span>Send</span>
              </button>
            </div>
            <div className="composer__hint">
              <span>Enter to send · Shift+Enter for a new line</span>
              <span className="composer__engine">
                {status?.ai.live ? `${status.ai.model}` : "Local engine"} · read-only
              </span>
            </div>
          </form>
        </section>

        <aside className="copilot-rail" aria-label="Copilot context">
          <section className="panel rail-panel">
            <div className="panel__head">
              <div>
                <h2 className="panel__title">In context</h2>
                <p className="panel__sub">What Sable can see in this chat.</p>
              </div>
            </div>
            <dl className="rail-facts">
              <div>
                <dt>Data scope</dt>
                <dd>Alerts, cases and Wazuh fleet</dd>
              </div>
              <div>
                <dt>Alerts</dt>
                <dd>{totalAlerts ?? "—"}</dd>
              </div>
              <div>
                <dt>Agents online</dt>
                <dd>
                  {status ? `${status.counts.agentsConnected} of ${status.counts.agentsConnected + status.counts.agentsDisconnected + status.counts.agentsPending}` : "—"}
                </dd>
              </div>
              <div>
                <dt>Engine</dt>
                <dd className="rail-facts__mono">
                  {status?.ai.live ? `${status.ai.provider} · ${status.ai.model}` : status?.ai.model ?? "Local rule engine"}
                </dd>
              </div>
              <div>
                <dt>Feed</dt>
                <dd>{status?.mode === "live" ? "Live Wazuh" : "Synthetic demo"}</dd>
              </div>
              {status?.lastSync ? (
                <div>
                  <dt>Last sync</dt>
                  <dd>{relativeTime(status.lastSync.finishedAt ?? status.lastSync.startedAt)}</dd>
                </div>
              ) : null}
            </dl>
          </section>

          <section className="panel rail-panel">
            <div className="panel__head">
              <div>
                <h2 className="panel__title">Try asking</h2>
              </div>
            </div>
            <div className="rail-prompts">
              {RAIL_PROMPTS.map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  className="rail-prompt"
                  onClick={() => void sendMessage(prompt)}
                  disabled={sending || booting}
                >
                  <span>{prompt}</span>
                  <Plus size={14} aria-hidden="true" />
                </button>
              ))}
            </div>
          </section>

          <section className="panel rail-panel rail-panel--note">
            <div className="rail-note">
              <ShieldCheck size={17} aria-hidden="true" />
              <div>
                <h3>Human approval stays with you</h3>
                <p>
                  Sable reads and recommends. It cannot isolate a host, disable an account or block an address from
                  chat — approve those actions on the alert itself.
                </p>
              </div>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
