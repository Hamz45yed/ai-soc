import type { ActionKind, EvidenceKind } from "@sable/shared";
import {
  ArrowUpRight,
  Ban,
  CheckCircle2,
  Cloud,
  FileText,
  Fingerprint,
  HardDrive,
  KeyRound,
  LogOut,
  Network,
  OctagonX,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
  Unplug,
  UserX,
  type LucideIcon,
} from "lucide-react";

const ACTION_ICONS: Record<ActionKind, LucideIcon> = {
  isolate_host: Unplug,
  block_ip: Ban,
  disable_user: UserX,
  kill_process: OctagonX,
  collect_forensics: HardDrive,
  rotate_credentials: KeyRound,
  revoke_sessions: LogOut,
  escalate: ArrowUpRight,
  close_alert: CheckCircle2,
};

const EVIDENCE_ICONS: Record<EvidenceKind, LucideIcon> = {
  process: Terminal,
  network: Network,
  auth: KeyRound,
  file: FileText,
  registry: SlidersHorizontal,
  cloud: Cloud,
  rule: ShieldAlert,
  identity: Fingerprint,
};

export function actionIcon(kind: ActionKind): LucideIcon {
  return ACTION_ICONS[kind] ?? ShieldAlert;
}

export function evidenceIcon(kind: EvidenceKind): LucideIcon {
  return EVIDENCE_ICONS[kind] ?? ShieldAlert;
}
