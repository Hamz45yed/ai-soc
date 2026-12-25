import { describe, expect, it } from "vitest";
import { createPrivacyRedactor, redactForRemote } from "./redact.js";

describe("privacy redaction for remote AI", () => {
  it("permanently removes secrets from keys and free text", () => {
    const input = {
      password: "Hunter2-SuperSecret!",
      nested: { apiKey: "sk-proj-abcdefghijklmnopqrstuvwxyz123456", access_token: "tok_live_1234567890" },
      headers: { authorization: "Bearer abcdefghijklmnop1234567890" },
      note: "password=Hunter2-SuperSecret! Authorization: Bearer abcdefghijklmnop1234567890",
      token: "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
      url: "https://admin:S3cretPass@files.example.com/a",
      pem: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtopsecret\n-----END RSA PRIVATE KEY-----",
      connectionString: "postgres://app:DbPassw0rd@db.internal:5432/app",
    };
    const redacted = createPrivacyRedactor().sanitize(input);
    const text = JSON.stringify(redacted);
    for (const secret of [
      "Hunter2-SuperSecret!",
      "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
      "tok_live_1234567890",
      "abcdefghijklmnop1234567890",
      "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
      "S3cretPass",
      "MIIEowIBAAKCAQEAtopsecret",
      "DbPassw0rd",
    ]) {
      expect(text, `secret leaked: ${secret}`).not.toContain(secret);
    }
    expect(redacted.password).toBe("[REDACTED]");
    expect(text).toContain("REDACTED");
  });

  it("pseudonymizes emails, IPs, usernames and hostnames and restores them in replies", () => {
    const redactor = createPrivacyRedactor();
    const input = {
      title: "Login for alice@example.com from 203.0.113.45",
      agent: { id: "001", name: "jumpbox-01", ip: "10.20.1.5" },
      data: {
        srcip: "198.51.100.9",
        user: "alice",
        dstuser: "CORP\\svc_deploy",
        email: "alice@example.com",
        password: "DoNotLeakThis!",
        command: "sudo: alice : TTY=pts/0 ; COMMAND=/bin/ls",
      },
      evidence: [{ id: "E1", title: "SSH", detail: "Accepted password for alice from 198.51.100.9" }],
      ipv6: "2001:db8::dead:beef",
      private: "ZGF0YQ==",
    };
    const redacted = redactor.sanitize(input);
    const text = JSON.stringify(redacted);
    for (const pii of ["alice@example.com", "203.0.113.45", "198.51.100.9", "10.20.1.5", "jumpbox-01", "alice", "svc_deploy", "2001:db8::dead:beef", "DoNotLeakThis!"]) {
      expect(text, `PII leaked: ${pii}`).not.toContain(pii);
    }
    expect(text).toContain("[EMAIL_1]");
    expect(text).toContain("[IP_1]");
    expect(text).toContain("[USER_1]");
    expect(text).toContain("[HOST_1]");
    expect(text).toContain("[REDACTED]");

    // Model (using placeholders) gets restored to real values in the final answer.
    const answer = redactor.restore(
      "Block [IP_1], disable [USER_1], contact [EMAIL_1] at [HOST_1]. Also [IP_3] and [IP_4] / [USER_2].",
    );
    expect(answer).toContain("203.0.113.45");
    expect(answer).toContain("alice@example.com");
    expect(answer).toContain("jumpbox-01");
    expect(answer).toContain("198.51.100.9");
    expect(answer).toContain("2001:db8::dead:beef");
    expect(answer).toContain("CORP\\svc_deploy");
    expect(answer).not.toContain("[REDACTED]");
    expect(answer).not.toContain("[IP_");
    // Permanently removed secret never comes back.
    expect(redactor.restore("[REDACTED]")).toBe("[REDACTED]");
  });

  it("reuses the same placeholder for repeated values and leaves non-PII text alone", () => {
    const value = redactForRemote({ a: "203.0.113.5", b: "from 203.0.113.5", c: "alert ALT-7001 rule 4.9.2" });
    expect(value.a).toBe("[IP_1]");
    expect(value.b).toBe("from [IP_1]");
    expect(value.c).toBe("alert ALT-7001 rule 4.9.2");
  });
});
