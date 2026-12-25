import { createHash } from "node:crypto";
import type {
  ActionKind,
  AiAssessment,
  AiReasoning,
  AlertDetail,
  Recommendation,
  RiskLevel,
} from "@sable/shared";

/**
 * Deterministic local triage engine (v2).
 *
 * Decisions are based only on structured Wazuh fields: the rule ID, rule
 * groups, rule level and specific telemetry fields such as data.srcip or
 * data.win.eventdata.commandLine. Free-text log content (title, description,
 * full_log, evidence prose) is never searched for words like "approved",
 * "scanner" or "helpdesk" and cannot make an alert look safe.
 */

export const LOCAL_TRIAGE_ENGINE = "sable-local-rules-v2";

export interface Finding {
  verdict: AiAssessment["verdict"];
  confidence: number;
  summary: string;
  kind: string;
  actions: Array<{
    kind: ActionKind;
    title: string;
    description: string;
    target: string;
    risk: RiskLevel;
  }>;
}

type Json = Record<string, unknown>;

function record(value: unknown): Json {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Json) : {};
}

function text(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return "";
}

function getPath(obj: unknown, path: string): unknown {
  let current: unknown = obj;
  for (const part of path.split(".")) {
    const next = record(current)[part];
    if (next === undefined) return undefined;
    current = next;
  }
  return current;
}

function numberValue(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && /^\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

function normalizeUser(value: string): string | null {
  const clean = value.trim().replace(/^.*\\/, "");
  return /^[A-Za-z0-9._@-]{2,64}$/.test(clean) ? clean : null;
}

export function looksLikeIp(value: string): boolean {
  return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value.trim());
}

/** Structured view of one alert. Only fields from raw Wazuh data are used for decisions. */
interface Features {
  alert: AlertDetail;
  ruleId: string;
  level: number;
  groups: Set<string>;
  data: Json;
  srcip: string | null;
  user: string | null;
  account: string | null;
  command: string;
  image: string;
  parentImage: string;
  eventId: number | null;
  attempts: number | null;
  pod: string;
  file: string;
}

function field(features: Pick<Features, "data">, ...paths: string[]): string {
  for (const path of paths) {
    const value = text(getPath(features.data, path));
    if (value) return value;
  }
  return "";
}

function extractFeatures(alert: AlertDetail): Features {
  const raw = record(alert.raw);
  const rule = record(raw.rule);
  const data = record(raw.data);
  const winEvent = record(getPath(data, "win.eventdata"));
  const winSystem = record(getPath(data, "win.system"));
  const groups = new Set(
    [
      ...alert.ruleGroups,
      ...(Array.isArray(rule.groups) ? rule.groups.map(String) : []),
    ].map((g) => g.trim().toLowerCase()),
  );

  const srcipRaw = field({ data }, "srcip", "src_ip", "source_ip", "win.eventdata.ipAddress", "win.eventdata.sourceIp");
  const userRaw = field(
    { data },
    "user",
    "dstuser",
    "srcuser",
    "win.eventdata.targetUserName",
    "win.eventdata.subjectUserName",
    "win.eventdata.user",
  );
  const accountRaw = field(
    { data },
    "account",
    "win.eventdata.targetUserName",
    "win.eventdata.memberName",
    "win.eventdata.samAccountName",
  );
  const command = [
    field({ data }, "commandLine", "win.eventdata.commandLine", "command", "win.eventdata.processCommandLine", "win.eventdata.scriptBlockText"),
  ]
    .filter(Boolean)
    .join(" ");
  const image = field({ data }, "image", "win.eventdata.image", "win.eventdata.newProcessName", "binary");
  const parentImage = field({ data }, "parentImage", "win.eventdata.parentImage", "win.eventdata.parentProcessName");
  const eventIdRaw =
    numberValue(getPath(winSystem, "eventID")) ??
    numberValue(getPath(data, "eventID")) ??
    numberValue(getPath(winEvent, "eventID"));
  const attempts =
    numberValue(field({ data }, "attempts", "failures", "failedAttempts", "win.eventdata.failureCount")) ?? null;
  const pod = field({ data }, "pod", "win.eventdata.pod", "kubernetes.pod");
  const file = field({ data }, "file", "path", "win.eventdata.targetFilename", "syscheck.path");

  return {
    alert,
    ruleId: String(alert.ruleId ?? rule.id ?? ""),
    level: alert.ruleLevel || Number(rule.level ?? 0) || 0,
    groups,
    data,
    srcip: looksLikeIp(srcipRaw) ? srcipRaw.trim() : null,
    user: normalizeUser(userRaw),
    account: normalizeUser(accountRaw),
    command,
    image,
    parentImage,
    eventId: eventIdRaw,
    attempts,
    pod,
    file,
  };
}

function has(features: Features, ...names: string[]): boolean {
  return names.some((name) => features.groups.has(name));
}

function hasGroupPart(features: Features, part: string): boolean {
  for (const group of features.groups) if (group.includes(part)) return true;
  return false;
}

function accountFromCommand(command: string): string | null {
  const tokens = command.trim().split(/\s+/).filter(Boolean);
  const idx = tokens.findIndex((token) => /(?:^|\/)(?:useradd|adduser|usermod)$/.test(token));
  if (idx === -1) return null;
  for (const token of tokens.slice(idx + 1)) {
    if (token.startsWith("-")) continue;
    const clean = token.replace(/^['"]|['"]$/g, "");
    if (/^[A-Za-z0-9._-]{2,32}$/.test(clean)) return clean;
  }
  return null;
}

const ENCODED_FLAGS = /(?:^|\s)[-/](?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{8,}|frombase64string|\s-w(?:indowstyle)?\s+(?:hidden|1)\b|\s-nop\b.*\s-enc\b|downloadstring|invoke-expression|\biex\s*\(/i;
const REMOTE_PIPE = /\b(?:curl|wget)\b[^\n]{0,400}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ksh|dash)\b/i;
const POWERSHELL_IMAGE = /(?:^|[\\/])(?:powershell|pwsh)(?:\.exe)?$/i;
const MAIL_PARENT = /(?:^|[\\/])(?:outlook|winword|excel|powerpnt)\.exe$/i;

function decide(features: Features): Finding {
  const { alert, data, level } = features;
  const severity = alert.severity;
  const highSeverity = severity === "critical" || severity === "high";
  const ip = features.srcip;
  const user = features.user;
  const web = has(features, "web", "accesslog", "waf", "httpd", "apache", "nginx");

  // 1. Successful authentication after a burst of failures.
  const successAuth = has(features, "authentication_success", "authentication_successful", "logon_success");
  const failedAuthBurst =
    has(features, "authentication_failed", "brute_force", "failed_login") ||
    (features.attempts ?? 0) >= 5 ||
    level >= 10;
  if (
    successAuth &&
    failedAuthBurst &&
    (has(features, "sshd", "ssh", "windows", "authentication", "syslog", "security") || features.attempts !== null)
  ) {
    return {
      verdict: "true_positive",
      confidence: 93,
      kind: "credential-compromise",
      summary: `Credential compromise is the most likely explanation on ${alert.agentName}. Wazuh recorded a successful login after repeated authentication failures, which fits brute force or credential stuffing rather than a user typo. Treat the account as compromised and cut off the source before it can be reused.`,
      actions: [
        ...(ip
          ? [{ kind: "block_ip" as const, title: `Block ${ip}`, description: "Drop traffic from the source address at the perimeter and on the host.", target: ip, risk: "low" as const }]
          : []),
        ...(user
          ? [{ kind: "disable_user" as const, title: `Disable ${user} and rotate its credentials`, description: "Stop further logins with the affected account until credentials are rotated.", target: user, risk: "medium" as const }]
          : []),
        { kind: "isolate_host", title: `Isolate ${alert.agentName}`, description: "Preserve volatile evidence, then cut network access except for the forensic channel.", target: alert.agentName, risk: "high" },
        { kind: "collect_forensics", title: `Collect evidence from ${alert.agentName}`, description: "Export authentication, process and network telemetry around the login window.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 2. Encoded or hidden PowerShell (rule groups + specific command/image fields).
  const powershellContext =
    has(features, "powershell", "ps_script", "powershell_script") ||
    has(features, "sysmon", "windows", "process_creation") ||
    hasGroupPart(features, "powershell");
  const commandHasEncoded = ENCODED_FLAGS.test(features.command);
  const imageIsPowerShell = POWERSHELL_IMAGE.test(features.image) || /powershell|pwsh/i.test(features.command);
  if (powershellContext && imageIsPowerShell && commandHasEncoded) {
    const fromMail = MAIL_PARENT.test(features.parentImage);
    return {
      verdict: "true_positive",
      confidence: fromMail ? 91 : 86,
      kind: "encoded-powershell",
      summary: `A hidden, encoded PowerShell command ran on ${alert.agentName}${fromMail ? " after being spawned by a document or mail client" : ""}. Encoding plus hidden execution is a common loader pattern, so treat the host as compromised until the decoded command is reviewed.`,
      actions: [
        { kind: "kill_process", title: "Terminate the PowerShell process", description: "Stop the encoded PowerShell process and any children it spawned.", target: "powershell.exe", risk: "medium" },
        ...(highSeverity
          ? [{ kind: "isolate_host" as const, title: `Isolate ${alert.agentName}`, description: "Contain the endpoint while the decoded payload and persistence are reviewed.", target: alert.agentName, risk: "high" as const }]
          : []),
        { kind: "collect_forensics", title: "Preserve the command line and script block logs", description: "Export PowerShell operational logs, Sysmon events and any downloaded files.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 3. Credential theft: LSASS memory access, DCSync, Kerberoasting.
  const lsassTarget = field({ data }, "targetImage", "win.eventdata.targetImage", "win.eventdata.sourceImage");
  if (
    has(features, "lsass_access", "credential_dump") ||
    (has(features, "credential_access") &&
      has(features, "sysmon", "windows", "security") &&
      (features.eventId === 10 || /lsass/i.test(lsassTarget)))
  ) {
    return {
      verdict: "true_positive",
      confidence: 88,
      kind: "lsass-access",
      summary: `A process requested memory access to LSASS on ${alert.agentName}. That is the standard credential-dumping pattern; even if the read was blocked, the host should be treated as exposed and investigated.`,
      actions: [
        ...(highSeverity
          ? [{ kind: "isolate_host" as const, title: `Isolate ${alert.agentName}`, description: "Contain the host while credentials and persistence are reviewed.", target: alert.agentName, risk: "high" as const }]
          : []),
        { kind: "collect_forensics", title: "Capture the accessing process and LSASS telemetry", description: "Export the binary, its hash, parent process and Sysmon events 10.", target: alert.agentName, risk: "low" },
        { kind: "escalate", title: "Escalate to the incident responder", description: "Hand off with the process tree and linked alerts attached.", target: "Incident responder", risk: "low" },
      ],
    };
  }

  if (has(features, "dcsync", "directory_replication") || (has(features, "directory_services") && (features.eventId === 4662 || has(features, "security")))) {
    return {
      verdict: "true_positive",
      confidence: 91,
      kind: "dcsync",
      summary: `A directory replication request from a non-domain-controller on ${alert.agentName} matches DCSync credential theft. Isolate the host and rotate any accounts with replication rights.`,
      actions: [
        { kind: "isolate_host", title: `Isolate ${alert.agentName}`, description: "Cut network access except for the forensic channel.", target: alert.agentName, risk: "high" },
        { kind: "rotate_credentials", title: "Rotate replication-capable credentials", description: "Reset krbtgt twice and rotate the account that requested replication.", target: "Replication-capable accounts", risk: "high" },
        { kind: "collect_forensics", title: "Capture directory-service and process telemetry", description: "Export 4662 events, PowerShell logs and SMB session records.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  if (has(features, "kerberos", "kerberoast", "kerberoasting") && (features.eventId === 4769 || has(features, "tgs") || level >= 8)) {
    return {
      verdict: "suspicious",
      confidence: 76,
      kind: "kerberos",
      summary: `A burst of Kerberos service-ticket requests on ${alert.agentName} looks like Kerberoasting, but an authorized identity assessment could produce a similar pattern. Confirm with the identity owner before resetting the service account.`,
      actions: [
        { kind: "escalate", title: "Confirm with the identity team", description: "Ask whether an assessment or scanner is scheduled before containing.", target: "Identity team", risk: "low" },
        { kind: "collect_forensics", title: "Export Kerberos ticket requests", description: "Preserve 4769 events and the list of requested SPNs.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 4. Remote script piped directly to a shell (specific command field or rule group).
  if (has(features, "remote_script", "curl_pipe_shell") || REMOTE_PIPE.test(features.command)) {
    return {
      verdict: "true_positive",
      confidence: 86,
      kind: "remote-script",
      summary: `A remote script was piped directly into a shell on ${alert.agentName}. That bypasses package review and executes with the user's privileges, which is a common malware install pattern; review the script and any persistence it created.`,
      actions: [
        ...(highSeverity
          ? [{ kind: "isolate_host" as const, title: `Isolate ${alert.agentName}`, description: "Cut network access while the downloaded payload is reviewed.", target: alert.agentName, risk: "high" as const }]
          : []),
        { kind: "collect_forensics", title: "Preserve the installer and downloaded payload", description: "Export the shell history, downloaded files and any launch agents or cron entries.", target: alert.agentName, risk: "low" },
        { kind: "escalate", title: "Confirm with the device owner", description: "Ask whether the software was installed intentionally before removing it.", target: "Device owner", risk: "low" },
      ],
    };
  }

  // 5. Cloud root / console login without MFA (provider group + structured event fields).
  const cloudProvider = has(features, "aws", "cloudtrail", "azure", "azuread", "gcp", "gcp_audit");
  const consoleEvent = /consolelogin|root_login|rootlogin/i.test(field({ data }, "eventName", "aws.eventName", "eventType"));
  if (cloudProvider && (consoleEvent || has(features, "cloud_root", "cloud_authentication") || level >= 10)) {
    return {
      verdict: "suspicious",
      confidence: 80,
      kind: "cloud-root",
      summary: `A privileged cloud sign-in on ${alert.agentName} needs confirmation. Login without MFA, or from a new network, is a likely account compromise until the platform owner confirms it.`,
      actions: [
        { kind: "revoke_sessions", title: "Revoke active cloud sessions", description: "Invalidate console sessions for the privileged account.", target: alert.agentName, risk: "medium" },
        { kind: "rotate_credentials", title: "Rotate the root credentials", description: "Change the console password, remove access keys and confirm hardware MFA.", target: alert.agentName, risk: "high" },
      ],
    };
  }

  // 6. Potential ransomware staging.
  if (has(features, "ransomware", "ransomware_staging")) {
    return {
      verdict: "suspicious",
      confidence: 72,
      kind: "ransomware-staging",
      summary: `Mass file renaming on ${alert.agentName} has the shape of ransomware staging. Isolate the host or share, preserve evidence and confirm scope before restoring anything.`,
      actions: [
        { kind: "isolate_host", title: `Isolate ${alert.agentName}`, description: "Disconnect the host from the network and disable inbound share access.", target: alert.agentName, risk: "high" },
        { kind: "collect_forensics", title: "Preserve rename logs and affected file list", description: "Export smb/audit logs and snapshot the directory before remediation.", target: alert.agentName, risk: "low" },
        { kind: "escalate", title: "Escalate to the incident commander", description: "Treat as a potential ransomware incident until scope is known.", target: "Incident commander", risk: "low" },
      ],
    };
  }

  // 7. Rootkit signals.
  if (has(features, "rootcheck", "rootkit")) {
    return {
      verdict: "suspicious",
      confidence: 62,
      kind: "rootkit",
      summary: `A rootkit indicator was reported on ${alert.agentName}. It could be a kernel-level hiding technique or a false positive from a vendor driver, so confirm on the host before rebuilding it.`,
      actions: [
        { kind: "escalate", title: "Escalate for host-level verification", description: "Ask the endpoint team to inspect the host out of band.", target: "Endpoint team", risk: "low" },
        { kind: "collect_forensics", title: "Preserve the rootcheck output", description: "Export the scan report, loaded module list and listening ports.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 8. Container / Kubernetes risk.
  if (has(features, "container_runtime", "kubernetes", "container")) {
    return {
      verdict: "suspicious",
      confidence: 70,
      kind: "container-risk",
      summary: `A container event on ${alert.agentName}${features.pod ? ` (${features.pod})` : ""} breaks the cluster's least-privilege baseline or needs review. Confirm whether it belongs to an approved runbook before removing it.`,
      actions: [
        { kind: "escalate", title: "Confirm the workload with the platform team", description: "Ask whether the pod belongs to an approved debugging or maintenance runbook.", target: "Platform team", risk: "low" },
        { kind: "collect_forensics", title: "Capture the pod spec and runtime events", description: "Export the pod manifest, image digest and process tree.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 9. New accounts and admin-group changes.
  if (has(features, "account_management", "user_creation", "admin_group_change")) {
    const account = features.account ?? accountFromCommand(features.command);
    return {
      verdict: "suspicious",
      confidence: 72,
      kind: "account-change",
      summary: `A local or domain account was created or changed on ${alert.agentName}. Confirm the requester and whether the new privileges are expected before dismissing it.`,
      actions: [
        ...(account
          ? [{ kind: "disable_user" as const, title: `Review and disable ${account}`, description: "Confirm the account owner before disabling; preserve its creation event.", target: account, risk: "medium" as const }]
          : []),
        { kind: "escalate", title: "Confirm the change with the system owner", description: "Check the change record and who requested the account or group change.", target: "System owner", risk: "low" },
        { kind: "collect_forensics", title: "Preserve account-change events", description: "Export the relevant security event IDs and parent process tree.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 10. Persistence mechanisms.
  if (has(features, "persistence", "scheduled_task", "startup_item")) {
    return {
      verdict: "suspicious",
      confidence: 74,
      kind: "persistence",
      summary: `A persistence mechanism was created on ${alert.agentName}. Confirm the scheduled task, service or startup entry was installed by an approved process before removing it.`,
      actions: [
        { kind: "escalate", title: "Confirm the persistence change with the owner", description: "Ask whether the task, service or startup entry is expected.", target: "System owner", risk: "low" },
        { kind: "collect_forensics", title: "Preserve the persistence artifact", description: "Export the scheduled task XML, service definition or startup item and its creator.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 11. Defender / security tooling disabled (never auto-cleared by log text).
  if (has(features, "defender", "antivirus_disabled", "security_tool_disabled")) {
    return {
      verdict: "suspicious",
      confidence: 72,
      kind: "defender-disabled",
      summary: `A security protection setting was changed on ${alert.agentName}. That is a common defense-evasion step before malware runs, so confirm who changed it and whether a signed management script or change record explains it.`,
      actions: [
        { kind: "escalate", title: "Confirm the change with IT", description: "Ask whether an approved remediation script or ticket covers this host.", target: "IT service desk", risk: "low" },
        { kind: "collect_forensics", title: "Export the registry change and process tree", description: "Preserve the parent process, script hash and change timestamp.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 12. File integrity / configuration changes.
  if (has(features, "syscheck", "file_integrity", "fim")) {
    const structuredApproval = has(features, "approved_change", "configuration_management");
    return {
      verdict: structuredApproval ? "benign" : "suspicious",
      confidence: structuredApproval ? 84 : 62,
      kind: "config-change",
      summary: structuredApproval
        ? `A file or configuration change on ${alert.agentName} carries the structured approved-change marker. Verify the change record, then treat it as benign.`
        : `A file or configuration change on ${alert.agentName} has no structured approved-change marker. Confirm with the system owner before dismissing it.`,
      actions: structuredApproval
        ? []
        : [
            { kind: "escalate", title: "Confirm the change with the system owner", description: "Ask whether a maintenance or deployment explains the diff.", target: "System owner", risk: "low" },
            { kind: "collect_forensics", title: "Preserve the file diff", description: "Export the before/after content and the process that wrote it.", target: alert.agentName, risk: "low" },
          ],
    };
  }

  // 13. Scanner noise is safe only when a structured scanner rule/group produced it.
  if (has(features, "internal_scanner", "scanner_noise", "authorized_scanner")) {
    return {
      verdict: "false_positive",
      confidence: 90,
      kind: "scanner-noise",
      summary: `Wazuh matched a structured authorized-scanner marker on ${alert.agentName}. No successful access or exploit outcome is described, so it can be dismissed after a quick sanity check.`,
      actions: [],
    };
  }

  // 14. Routine lifecycle / hygiene groups.
  if (has(features, "agent_hygiene", "certificate_monitoring")) {
    return {
      verdict: "benign",
      confidence: 86,
      kind: "hygiene",
      summary: `This alert comes from a routine hygiene or lifecycle group on ${alert.agentName}, not malicious activity. Confirm the expected state and close it out.`,
      actions: [],
    };
  }

  if (has(features, "vulnerability-detector", "vulnerability")) {
    return {
      verdict: "suspicious",
      confidence: 72,
      kind: "vulnerability",
      summary: `A vulnerable package was reported on ${alert.agentName}. There is no exploitation evidence in the alert itself, but the exposure should be patched or mitigated on schedule.`,
      actions: [
        { kind: "escalate", title: "Create a patch task", description: "Assign the vulnerability to the system owner with the affected package and fix version.", target: "System owner", risk: "low" },
      ],
    };
  }

  // 15. Web attacks (rule group + level; no keyword search).
  if (web && has(features, "attack", "web_attack", "waf", "sqli", "xss") && level >= 6) {
    return {
      verdict: "true_positive",
      confidence: 84,
      kind: "web-attack",
      summary: `A web attack rule fired for traffic reaching ${alert.agentName}. Confirm whether the request was blocked; if so, keep the evidence and block the source, otherwise escalate as a possible breach.`,
      actions: [
        ...(ip ? [{ kind: "block_ip" as const, title: `Block ${ip}`, description: "Drop the attacking source at the edge.", target: ip, risk: "low" as const }] : []),
        { kind: "collect_forensics", title: "Export web and WAF logs", description: "Preserve the request and response around the payload.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 16. Fallback: severity-aware call with no text heuristics.
  if (highSeverity) {
    return {
      verdict: "suspicious",
      confidence: 64,
      kind: "high-severity-unknown",
      summary: `The activity on ${alert.agentName} is unusual enough to need a human decision, but the local engine does not recognize the pattern strongly enough to call it malicious. Confirm with the system owner and preserve the evidence.`,
      actions: [
        { kind: "escalate", title: "Confirm with the system owner", description: "Ask whether the activity is expected before containing.", target: "System owner", risk: "low" },
        { kind: "collect_forensics", title: "Preserve relevant telemetry", description: "Export the events referenced in this alert while they are still retained.", target: alert.agentName, risk: "low" },
      ],
    };
  }
  return {
    verdict: "suspicious",
    confidence: 56,
    kind: "low-signal",
    summary: `This alert on ${alert.agentName} is low-signal on its own. Check whether it correlates with recent changes or higher-severity alerts before closing it.`,
    actions: [
      { kind: "escalate", title: "Confirm with the system owner", description: "Ask whether the activity is expected.", target: "System owner", risk: "low" },
    ],
  };
}

function recommendationId(alertId: string, action: Finding["actions"][number], prefix: string): string {
  const digest = createHash("sha1")
    .update(`${action.kind}|${action.target}|${action.title}`.toLowerCase())
    .digest("hex")
    .slice(0, 10);
  return `rec-${alertId}-${prefix}-${digest}`;
}

function buildRecommendations(alert: AlertDetail, finding: Finding): Recommendation[] {
  return finding.actions.slice(0, 4).map((action) => ({
    id: recommendationId(alert.id, action, "auto"),
    ...action,
    status: "pending",
  }));
}

export function localTriage(alert: AlertDetail): AiAssessment {
  const features = extractFeatures(alert);
  const finding = decide(features);
  const evidenceIds = alert.evidence.map((item) => item.id);
  const e = (index: number) => evidenceIds[Math.min(index, Math.max(0, evidenceIds.length - 1))] ?? "E1";

  const reasoning: AiReasoning[] = [
    {
      text: `Wazuh rule ${alert.ruleId} (level ${features.level}) fired on ${alert.agentName}; rule groups: ${[...features.groups].join(", ") || "none"}.`,
      evidenceIds: [e(evidenceIds.length - 1)],
    },
  ];
  if (alert.evidence.length > 1) {
    reasoning.push({
      text: alert.evidence[1].detail,
      evidenceIds: [e(1), e(0)].filter((id, index, arr) => arr.indexOf(id) === index),
    });
  }
  reasoning.push({
    text: `Structured rule: ${finding.kind.replace(/-/g, " ")}. ${finding.verdict === "suspicious" ? "Confirm with the owner before containing." : finding.verdict === "true_positive" ? "The evidence supports containment." : "No malicious outcome is evident."}`,
    evidenceIds: evidenceIds.slice(0, 2),
  });

  return {
    verdict: finding.verdict,
    confidence: finding.confidence,
    summary: finding.summary,
    reasoning,
    recommendations: buildRecommendations(alert, finding),
    engine: LOCAL_TRIAGE_ENGINE,
  };
}
