import type {
  ActionKind,
  AiAssessment,
  AiReasoning,
  AlertDetail,
  Recommendation,
  RiskLevel,
} from "@sable/shared";

/**
 * Deterministic local triage engine.
 *
 * It is intentionally rule-based and transparent: no API key is required for
 * Sable to be useful on a fresh install. When an OpenAI-compatible model is
 * configured, the remote engine replaces this for new triage and re-triage.
 */

export const LOCAL_TRIAGE_ENGINE = "sable-local-rules-v1";

interface Finding {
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

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

function collectHaystack(alert: AlertDetail): string {
  return [
    alert.title,
    alert.description,
    alert.ruleGroups.join(" "),
    alert.mitre.map((m) => `${m.tactic} ${m.technique} ${m.id}`).join(" "),
    JSON.stringify(alert.raw),
    alert.evidence.map((e) => `${e.title} ${e.detail} ${e.indicator ?? ""}`).join(" "),
  ]
    .join(" ")
    .toLowerCase();
}

function extractIp(alert: AlertDetail): string | null {
  const raw = JSON.stringify(alert.raw);
  const rawMatch = /"(?:srcip|src_ip|source_ip|remote_ip)"\s*:\s*"([^"]+)"/i.exec(raw);
  if (rawMatch) return rawMatch[1];
  for (const item of alert.evidence) {
    if (item.indicator && /^\d{1,3}(\.\d{1,3}){3}$/.test(item.indicator)) return item.indicator;
  }
  const text = `${alert.title} ${alert.description} ${alert.evidence.map((e) => e.detail).join(" ")}`;
  const ips = text.match(IPV4) ?? [];
  return ips.find((ip) => !ip.startsWith("10.") && !ip.startsWith("192.168.") && !ip.startsWith("127.")) ?? null;
}

function extractTargetUser(alert: AlertDetail): string | null {
  const raw = JSON.stringify(alert.raw);
  const match = /"(?:user|username|dstuser|target_user|account)"\s*:\s*"([^"]+)"/i.exec(raw);
  if (match) return match[1].replace(/^.*\\\\/, "");
  const text = `${alert.title} ${alert.description} ${alert.evidence.map((e) => e.detail).join(" ")}`;
  const user = /\b(?:user|account|by)\s+([a-z][a-z0-9._-]{2,24})\b/i.exec(text);
  return user ? user[1] : null;
}

function decide(alert: AlertDetail, hay: string): Finding {
  const ip = extractIp(alert);
  const user = extractTargetUser(alert);
  const severity = alert.severity;
  const highSeverity = severity === "critical" || severity === "high";

  // 1. Successful authentication after a burst of failures.
  if (
    /(successful|accepted).*(ssh|login|password)/.test(hay) &&
    /(failed|failure|brute|attempt)/.test(hay)
  ) {
    return {
      verdict: "true_positive",
      confidence: 93,
      kind: "credential-compromise",
      summary: `Credential compromise is the most likely explanation on ${alert.agentName}. A successful remote login came right after repeated password failures, which fits brute force or credential stuffing rather than a user typo. Treat the account as compromised and cut off the source before it can be reused.`,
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

  // 2. Encoded or hidden PowerShell.
  if (
    /(powershell|pwsh)/.test(hay) &&
    /(encodedcommand|-enc\b|base64|hidden|-w hidden|frombase64string)/.test(hay)
  ) {
    const fromMail = /(outlook|winword|excel|phish|attachment)/.test(hay);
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

  // 3. Credential dumping / DCSync / Kerberoasting.
  if (/lsass/.test(hay) && /(read|access|dump|handle|memory)/.test(hay)) {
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

  if (/(dcsync|replication|dsreplication|getchanges)/.test(hay)) {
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

  if (/(kerberoast|tgs|4769|rc4-hmac|service ticket)/.test(hay)) {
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

  // 4. Remote script piped to a shell.
  if (/(curl|wget)[^.]{0,120}(\|\s*(sudo\s+)?(sh|bash|zsh))/.test(hay) || /piped to (a )?shell/.test(hay)) {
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

  // 5. Cloud root login without MFA.
  if (/(aws|azure|gcp|cloudtrail|consolelogin)/.test(hay) && /(root|console|mfa)/.test(hay)) {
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
  if (/(ransom|\.locked|mass file rename|encrypted for impact|rename burst)/.test(hay)) {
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
  if (/(rootkit|hidden process|hidden pid)/.test(hay)) {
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
  if (/(privileged container|privileged pod|hostpid|hostpath)/.test(hay)) {
    return {
      verdict: "suspicious",
      confidence: 70,
      kind: "privileged-container",
      summary: `A privileged container ran on ${alert.agentName}, which breaks the cluster's least-privilege baseline. Confirm whether it belongs to an approved runbook before removing it.`,
      actions: [
        { kind: "escalate", title: "Confirm the workload with the platform team", description: "Ask whether the pod belongs to an approved debugging or maintenance runbook.", target: "Platform team", risk: "low" },
        { kind: "collect_forensics", title: "Capture the pod spec and runtime events", description: "Export the pod manifest, image digest and process tree.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // 9. Defense evasion and configuration changes.
  if (/(defender|real-time protection|antivirus).*(disabled|turned off|disable)/.test(hay)) {
    const managed = /(ticket|it-onboard|management script|remediation|scheduled task from it|helpdesk)/.test(hay);
    if (managed) {
      return {
        verdict: "false_positive",
        confidence: 87,
        kind: "managed-defender-change",
        summary: `The security tooling change on ${alert.agentName} appears to come from an approved IT workflow. Keep it as a false positive only if the referenced ticket and script signature check out.`,
        actions: [],
      };
    }
    return {
      verdict: "suspicious",
      confidence: 72,
      kind: "defender-disabled",
      summary: `Real-time protection was disabled on ${alert.agentName} without a clear management-script or ticket match. That is a common defense-evasion step before malware runs, so confirm who changed it.`,
      actions: [
        { kind: "escalate", title: "Confirm the change with IT", description: "Ask whether an approved remediation script or ticket covers this host.", target: "IT service desk", risk: "low" },
        { kind: "collect_forensics", title: "Export the registry change and process tree", description: "Preserve the parent process, script hash and change timestamp.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  if (/(scanner|404 probe|internalasm|active scanning)/.test(hay)) {
    return {
      verdict: "false_positive",
      confidence: 90,
      kind: "scanner-noise",
      summary: `This looks like scanner or internet background noise on ${alert.agentName}. No successful access or exploit outcome is described, so it can be dismissed after a quick sanity check.`,
      actions: [],
    };
  }

  if (/(file integrity|checksum changed|config(uration)? changed|nginx)/.test(hay)) {
    const approved = /(ansible|change ticket|change chg|approved|rollout|maintenance|configuration management)/.test(hay);
    return {
      verdict: approved ? "benign" : "suspicious",
      confidence: approved ? 84 : 62,
      kind: "config-change",
      summary: approved
        ? `A file or configuration change on ${alert.agentName} lines up with an approved management rollout. Verify the change record, then treat it as benign.`
        : `A file or configuration change on ${alert.agentName} has no clear approved change behind it. Confirm with the system owner before dismissing it.`,
      actions: approved
        ? []
        : [
            { kind: "escalate", title: "Confirm the change with the system owner", description: "Ask whether a maintenance or deployment explains the diff.", target: "System owner", risk: "low" },
            { kind: "collect_forensics", title: "Preserve the file diff", description: "Export the before/after content and the process that wrote it.", target: alert.agentName, risk: "low" },
          ],
    };
  }

  if (/(agent upgraded|agent.*behind|agent version|certificate expires|print spooler|account lockout)/.test(hay)) {
    return {
      verdict: "benign",
      confidence: 86,
      kind: "hygiene",
      summary: `This reads as routine hygiene or lifecycle noise on ${alert.agentName}, not malicious activity. Confirm the expected state and close it out.`,
      actions: [],
    };
  }

  if (/(vulnerab|cve-)/.test(hay)) {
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

  if (/(sql injection|union select|xss|cross-site)/.test(hay)) {
    return {
      verdict: "true_positive",
      confidence: 84,
      kind: "web-attack",
      summary: `A web attack payload reached ${alert.agentName}. Confirm whether the request was blocked; if so, keep the evidence and block the source, otherwise escalate as a possible breach.`,
      actions: [
        ...(ip ? [{ kind: "block_ip" as const, title: `Block ${ip}`, description: "Drop the attacking source at the edge.", target: ip, risk: "low" as const }] : []),
        { kind: "collect_forensics", title: "Export web and WAF logs", description: "Preserve the request and response around the payload.", target: alert.agentName, risk: "low" },
      ],
    };
  }

  // Fallback: severity-aware suspicious/benign call.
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

function buildRecommendations(alert: AlertDetail, finding: Finding): Recommendation[] {
  return finding.actions.slice(0, 4).map((action, index) => ({
    id: `rec-${alert.id}-auto-${index + 1}`,
    ...action,
    status: "pending",
  }));
}

export function localTriage(alert: AlertDetail): AiAssessment {
  const hay = collectHaystack(alert);
  const finding = decide(alert, hay);
  const evidenceIds = alert.evidence.map((item) => item.id);
  const e = (index: number) => evidenceIds[Math.min(index, Math.max(0, evidenceIds.length - 1))] ?? "E1";

  const reasoning: AiReasoning[] = [
    {
      text: `Wazuh rule ${alert.ruleId} fired on ${alert.agentName}: ${alert.description}`,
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
    text: `Pattern match: ${finding.kind.replace(/-/g, " ")}. ${finding.verdict === "suspicious" ? "Confirm with the owner before containing." : finding.verdict === "true_positive" ? "The evidence supports containment." : "No malicious outcome is evident."}`,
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

/** Lightweight helper used in tests and by the sync pipeline. */
export function looksLikeIp(value: string): boolean {
  return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value);
}
