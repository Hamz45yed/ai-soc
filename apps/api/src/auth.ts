import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import type { MeResponse } from "@sable/shared";
import type { Store, UserRecord } from "./db.js";

declare module "fastify" {
  interface FastifyRequest {
    user: MeResponse | null;
  }
}

export const SESSION_COOKIE = "sable_session";
export const DEFAULT_ROLE = "Tier 2 SOC Analyst";

const SCRYPT_KEYLEN = 64;

/** Hash a password with a per-user random salt. Format: scrypt$<saltHex>$<hashHex>. */
export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const derived = scryptSync(password, salt, SCRYPT_KEYLEN);
  return `scrypt$${salt.toString("hex")}$${derived.toString("hex")}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  try {
    const salt = Buffer.from(parts[1], "hex");
    const expected = Buffer.from(parts[2], "hex");
    if (expected.length !== SCRYPT_KEYLEN) return false;
    const actual = scryptSync(password, salt, SCRYPT_KEYLEN);
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export function initialOf(name: string): string {
  return name
    .trim()
    .split(/\s+/)
    .map((part) => part[0])
    .join("")
    .slice(0, 2)
    .toUpperCase() || "?";
}

export function toMe(user: UserRecord): MeResponse {
  return {
    username: user.username,
    name: user.displayName,
    initials: initialOf(user.displayName),
    role: user.role,
  };
}

function tokenHash(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function createSession(
  store: Store,
  userId: string,
  ttlHours: number,
  now: Date = new Date(),
): { token: string; expiresAt: string; maxAgeSeconds: number } {
  const token = randomBytes(32).toString("base64url");
  const maxAgeSeconds = Math.max(1, Math.round(ttlHours * 3600));
  const expiresAt = new Date(now.getTime() + maxAgeSeconds * 1000).toISOString();
  store.createSession(tokenHash(token), userId, expiresAt);
  store.deleteExpiredSessions(now.toISOString());
  return { token, expiresAt, maxAgeSeconds };
}

export function resolveSessionUser(store: Store, token: string | undefined, now: Date = new Date()): MeResponse | null {
  if (!token) return null;
  const session = store.getSession(tokenHash(token));
  if (!session) return null;
  if (Date.parse(session.expiresAt) <= now.getTime()) {
    store.deleteSession(tokenHash(token));
    return null;
  }
  const user = store.getUserById(session.userId);
  return user ? toMe(user) : null;
}

export function revokeSession(store: Store, token: string | undefined): void {
  if (token) store.deleteSession(tokenHash(token));
}

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(value);
    } catch {
      out[key] = value;
    }
  }
  return out;
}

export function sessionCookie(token: string, maxAgeSeconds: number, secure: boolean): string {
  const parts = [
    `${SESSION_COOKIE}=${token}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function clearSessionCookie(secure: boolean): string {
  const parts = [`${SESSION_COOKIE}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

/* --------------------------- first-run setup code ------------------------ */

/** Human-friendly one-time setup code, e.g. K7QM-3XPD-9WRT. */
export function generateSetupCode(): string {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const bytes = randomBytes(10);
  let raw = "";
  for (let i = 0; i < 10; i += 1) raw += alphabet[bytes[i] % alphabet.length];
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 10)}`;
}

export function hashSetupCode(code: string): string {
  return createHash("sha256").update(code.trim().toUpperCase()).digest("hex");
}

export function verifySetupCode(code: string, expectedHash: string): boolean {
  const actual = Buffer.from(hashSetupCode(code), "hex");
  const expected = Buffer.from(expectedHash, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
