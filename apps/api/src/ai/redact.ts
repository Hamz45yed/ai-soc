/**
 * Privacy redaction for anything sent to a remote AI provider.
 *
 * - Secrets (passwords, tokens, API keys, cookies, private keys, URL
 *   credentials) are permanently replaced with [REDACTED] / [REDACTED_TOKEN].
 * - Personal data (emails, IP addresses, usernames, agent/host names) is
 *   replaced with deterministic placeholders like [IP_1] / [USER_2]. The same
 *   redactor can restore those placeholders in the model's response, so the
 *   model never sees the real values but recommendations can still name them.
 */

const SECRET_KEY_RE =
  /(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|authorization|cookie|session[_-]?id|private[_-]?key|access[_-]?key|client[_-]?secret|refresh[_-]?token|credential)/i;

const USER_KEYS = new Set([
  "user",
  "username",
  "srcuser",
  "dstuser",
  "targetusername",
  "subjectusername",
  "membername",
  "samaccountname",
  "account",
  "accountname",
  "owner",
  "assignee",
  "decidedby",
  "createdby",
  "requester",
]);
const HOST_KEYS = new Set(["agentname", "hostname", "host", "computer", "nodename"]);

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]"],
  [/\b(password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|refresh[_-]?token|client[_-]?secret)\b\s*([:=])\s*("(?:[^"\\]|\\.)*"|'[^']*'|[^\s,;]+)/gi, "$1$2[REDACTED]"],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 [REDACTED]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED_TOKEN]"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_TOKEN]"],
  [/\bsk-[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_TOKEN]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_TOKEN]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED_TOKEN]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_TOKEN]"],
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, "$1[REDACTED]@"],
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV6_RE =
  /(?<![0-9a-f:.])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?|:(?::[0-9a-f]{1,4}){1,7})(?![0-9a-f:.])/gi;
const SUDO_USER_RE = /(\bsudo:\s+)([A-Za-z0-9._-]+)(\s*:)/g;
const SSH_USER_RE = /(\b(?:Accepted|Failed) password for )([A-Za-z0-9._-]+)( from )/g;
const LABELED_USER_RE = /\b(user|username|account|owner)\s*([:=])\s*("[^"]+"|'[^']+'|[A-Za-z0-9._\\-]+)/gi;

export class PrivacyRedactor {
  private readonly forward = new Map<string, string>();
  private readonly reverse = new Map<string, string>();
  private readonly counters: Record<string, number> = {};

  private placeholder(kind: "EMAIL" | "IP" | "USER" | "HOST", original: string): string {
    const key = `${kind}:${original}`;
    const existing = this.forward.get(key);
    if (existing) return existing;
    const next = (this.counters[kind] ?? 0) + 1;
    this.counters[kind] = next;
    const value = `[${kind}_${next}]`;
    this.forward.set(key, value);
    this.reverse.set(value, original);
    return value;
  }

  private redactText(value: string): string {
    let out = value;
    for (const [pattern, replacement] of SECRET_PATTERNS) out = out.replace(pattern, replacement);
    out = out.replace(EMAIL_RE, (match) => this.placeholder("EMAIL", match));
    out = out.replace(IPV4_RE, (match) => (isValidIpv4(match) ? this.placeholder("IP", match) : match));
    out = out.replace(IPV6_RE, (match) => this.placeholder("IP", match));
    out = out.replace(SUDO_USER_RE, (_m, a: string, user: string, b: string) => `${a}${this.placeholder("USER", user)}${b}`);
    out = out.replace(SSH_USER_RE, (_m, a: string, user: string, b: string) => `${a}${this.placeholder("USER", user)}${b}`);
    out = out.replace(LABELED_USER_RE, (match, label: string, sep: string, raw: string) => {
      const unquoted = raw.replace(/^["']|["']$/g, "");
      if (unquoted.startsWith("[")) return match;
      const quote = raw.startsWith('"') ? '"' : raw.startsWith("'") ? "'" : "";
      return `${label}${sep}${quote}${this.placeholder("USER", unquoted)}${quote}`;
    });
    return out;
  }

  private walk(value: unknown, path: string[], key: string | null): unknown {
    if (typeof value === "string") {
      if (key) {
        const normalized = normalizeKey(key);
        if (SECRET_KEY_RE.test(key)) return "[REDACTED]";
        if (normalized === "email" || normalized === "mail" || normalized === "emailaddress") {
          return this.placeholder("EMAIL", value);
        }
        if (USER_KEYS.has(normalized)) return this.placeholder("USER", value);
        if (HOST_KEYS.has(normalized)) return this.placeholder("HOST", value);
        if (normalized === "name") {
          const parentPath = path.slice(0, -1).map((part) => part.toLowerCase());
          if (parentPath.some((part) => ["agent", "agents", "host", "hosts", "computer", "manager"].includes(part))) {
            return this.placeholder("HOST", value);
          }
        }
      }
      return this.redactText(value);
    }
    if (Array.isArray(value)) return value.map((item, index) => this.walk(item, [...path, String(index)], null));
    if (value && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [childKey, childValue] of Object.entries(value as Record<string, unknown>)) {
        if (SECRET_KEY_RE.test(childKey) && childValue !== null && childValue !== undefined) {
          out[childKey] = "[REDACTED]";
        } else {
          out[childKey] = this.walk(childValue, [...path, childKey], childKey);
        }
      }
      return out;
    }
    return value;
  }

  sanitize<T>(value: T): T {
    return this.walk(value, [], null) as T;
  }

  /** Restore placeholders in a string returned by the model. Unknown text is untouched. */
  restore(value: string): string {
    let out = value;
    for (const [placeholder, original] of this.reverse) out = out.split(placeholder).join(original);
    return out;
  }
}

export function createPrivacyRedactor(): PrivacyRedactor {
  return new PrivacyRedactor();
}

/** One-way convenience helper (no restore map) for logs/tests. */
export function redactForRemote<T>(value: T): T {
  return new PrivacyRedactor().sanitize(value);
}
