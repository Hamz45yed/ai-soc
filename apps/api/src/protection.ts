import dns from "node:dns";
import os from "node:os";

/**
 * Never-block list.
 *
 * An approval for a block_ip action is refused when the target is:
 *  - a loopback, link-local, multicast or broadcast address,
 *  - an address on this Sable host's network interfaces or a DNS server,
 *  - the Wazuh Manager/Indexer host (literal IP or resolved hostname),
 *  - listed in SABLE_NEVER_BLOCK_IPS (CIDRs allowed) or the category lists
 *    SABLE_MANAGER_IPS, SABLE_GATEWAY_IPS, SABLE_DNS_IPS and SABLE_ADMIN_IPS.
 */
export interface ProtectionConfig {
  entries: string[];
  hostnames: string[];
}

export interface ProtectionOptions {
  skipSystem?: boolean;
  interfaces?: () => ReturnType<typeof os.networkInterfaces>;
  dnsServers?: () => string[];
  lookupHostname?: (hostname: string) => Promise<string[]>;
}

type ParsedIp = { version: 4; value: bigint } | { version: 6; value: bigint };

function normalizeIp(value: string): string {
  let ip = value.trim().toLowerCase();
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);
  const zone = ip.indexOf("%");
  if (zone !== -1) ip = ip.slice(0, zone);
  if (ip.startsWith("::ffff:")) {
    const tail = ip.slice("::ffff:".length);
    if (parseIpv4(tail) !== null) return tail;
  }
  return ip;
}

function parseIpv4(value: string): bigint | null {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  let out = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    out = (out << 8n) | BigInt(n);
  }
  return out;
}

function parseIpv6(value: string): bigint | null {
  if (!value.includes(":")) return null;
  if ((value.match(/:/g) ?? []).length > 7) return null;
  let text = value;
  // Embedded IPv4 suffix, e.g. ::ffff:192.0.2.1
  const lastColon = text.lastIndexOf(":");
  const tail = text.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4(tail);
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    text = `${text.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (left.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return null;
  if (right.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return null;
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1) {
    if (left.length !== 8) return null;
  } else if (missing < 1) {
    return null;
  }
  const groups = [...left, ...Array(Math.max(0, missing)).fill("0"), ...right];
  if (groups.length !== 8) return null;
  let out = 0n;
  for (const group of groups) out = (out << 16n) | BigInt(parseInt(group, 16));
  return out;
}

function parseIp(value: string): ParsedIp | null {
  const normalized = normalizeIp(value);
  if (!normalized) return null;
  const v4 = parseIpv4(normalized);
  if (v4 !== null) return { version: 4, value: v4 };
  const v6 = parseIpv6(normalized);
  if (v6 !== null) return { version: 6, value: v6 };
  return null;
}

function prefixMask(bits: number, width: number): bigint {
  if (bits <= 0) return 0n;
  if (bits >= width) return (1n << BigInt(width)) - 1n;
  return ((1n << BigInt(bits)) - 1n) << BigInt(width - bits);
}

const IMPLICIT_RANGES: Array<{ cidr: string }> = [
  { cidr: "0.0.0.0/8" },
  { cidr: "127.0.0.0/8" },
  { cidr: "169.254.0.0/16" },
  { cidr: "224.0.0.0/4" },
  { cidr: "255.255.255.255/32" },
  { cidr: "::/128" },
  { cidr: "::1/128" },
  { cidr: "fe80::/10" },
  { cidr: "ff00::/8" },
];

function matchesEntry(ip: ParsedIp, entry: string): boolean {
  const trimmed = entry.trim();
  if (!trimmed) return false;
  const slash = trimmed.lastIndexOf("/");
  if (slash !== -1) {
    const base = parseIp(trimmed.slice(0, slash));
    if (!base || base.version !== ip.version) return false;
    const bits = Number(trimmed.slice(slash + 1));
    const width = base.version === 4 ? 32 : 128;
    if (!Number.isInteger(bits) || bits < 0 || bits > width) return false;
    const mask = prefixMask(bits, width);
    return (ip.value & mask) === (base.value & mask);
  }
  const single = parseIp(trimmed);
  return Boolean(single && single.version === ip.version && single.value === ip.value);
}

export function isProtectedIp(ip: string, entries: string[] = []): boolean {
  const parsed = parseIp(ip);
  if (!parsed) return false;
  for (const range of IMPLICIT_RANGES) {
    if (matchesEntry(parsed, range.cidr)) return true;
  }
  return entries.some((entry) => matchesEntry(parsed, entry));
}

export function splitList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(/[\s,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function hostFromUrl(url: string | undefined): string | null {
  const trimmed = (url ?? "").trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (!parsed.hostname) return null;
    return normalizeIp(parsed.hostname);
  } catch {
    return null;
  }
}

export function buildProtectionConfig(
  env: Record<string, string | undefined>,
  options: ProtectionOptions = {},
): ProtectionConfig {
  const entries = [
    ...splitList(env.SABLE_NEVER_BLOCK_IPS),
    ...splitList(env.SABLE_MANAGER_IPS),
    ...splitList(env.SABLE_GATEWAY_IPS),
    ...splitList(env.SABLE_DNS_IPS),
    ...splitList(env.SABLE_ADMIN_IPS),
  ];
  const hostnames: string[] = [];

  if (!options.skipSystem) {
    const interfaces = (options.interfaces ?? os.networkInterfaces)();
    for (const addresses of Object.values(interfaces)) {
      for (const address of addresses ?? []) entries.push(address.address);
    }
    for (const server of (options.dnsServers ?? dns.getServers)()) entries.push(server);
    for (const key of ["WAZUH_API_URL", "WAZUH_INDEXER_URL"] as const) {
      const host = hostFromUrl(env[key]);
      if (!host) continue;
      if (parseIp(host)) entries.push(host);
      else hostnames.push(host);
    }
  } else {
    for (const key of ["WAZUH_API_URL", "WAZUH_INDEXER_URL"] as const) {
      const host = hostFromUrl(env[key]);
      if (!host) continue;
      if (parseIp(host)) entries.push(host);
      else hostnames.push(host);
    }
  }

  return { entries: [...new Set(entries)], hostnames: [...new Set(hostnames.map((h) => h.toLowerCase()))] };
}

const defaultLookupHostname = async (hostname: string): Promise<string[]> => {
  try {
    const records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
    return records.map((record) => record.address);
  } catch {
    return [];
  }
};

export function isProtectedTargetSync(target: string, config: ProtectionConfig): boolean {
  const normalized = normalizeIp(target);
  if (!normalized) return false;
  if (config.hostnames.includes(normalized)) return true;
  if (isProtectedIp(normalized, config.entries)) return true;
  return config.entries.some((entry) => entry.trim().toLowerCase() === normalized);
}

export async function isProtectedTarget(
  target: string,
  config: ProtectionConfig,
  options: { lookupHostname?: (hostname: string) => Promise<string[]> } = {},
): Promise<boolean> {
  if (isProtectedTargetSync(target, config)) return true;
  const normalized = normalizeIp(target);
  if (!parseIp(normalized)) return false;
  const lookup = options.lookupHostname ?? defaultLookupHostname;
  for (const hostname of config.hostnames) {
    const addresses = await lookup(hostname);
    if (addresses.some((address) => normalizeIp(address) === normalized)) return true;
  }
  return false;
}

export function describeProtectionConfig(config: ProtectionConfig): string {
  const parts = [`${config.entries.length} address entries`];
  if (config.hostnames.length) parts.push(`hostnames: ${config.hostnames.join(", ")}`);
  return parts.join("; ");
}
