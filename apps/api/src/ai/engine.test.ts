import type { AlertDetail } from "@sable/shared";
import { afterEach, describe, expect, it, vi } from "vitest";
import { applyLocalRiskFloor, createAiEngine } from "./engine.js";
import { localTriage } from "./local.js";

const ENV = {
  AI_PROVIDER: "remote",
  AI_API_KEY: "test-key",
  AI_BASE_URL: "https://model.example/v1",
  AI_MODEL: "test-model",
};

function makeAlert(): AlertDetail {
  const now = new Date().toISOString();
  return {
    id: "ALT-555555",
    title: "SSH authentication succeeded after recent password failures from the same source IP.",
    description: "sshd accepted password after failures",
    severity: "critical",
    verdict: "untriaged",
    confidence: null,
    summary: null,
    reasoning: [],
    evidence: [
      { id: "E1", timestamp: now, kind: "rule", title: "Rule", detail: "rule fired", source: "wazuh" },
      { id: "E2", timestamp: now, kind: "auth", title: "SSH", detail: "accepted after failures", source: "sshd" },
    ],
    recommendations: [],
    status: "new",
    agentId: "001",
    agentName: "jumphost-01",
    agentIp: "10.20.1.5",
    ruleId: "100821",
    ruleLevel: 12,
    ruleGroups: ["linux", "sable", "authentication_success", "brute_force", "ssh"],
    mitre: [],
    timestamp: now,
    assignee: null,
    caseId: null,
    source: "wazuh",
    raw: {
      rule: { id: "100821", level: 12, groups: ["linux", "sable", "authentication_success", "brute_force", "ssh"] },
      data: { srcip: "203.0.113.50", dstuser: "svc_deploy", attempts: 47 },
    },
    pendingActions: 0,
    evidenceCount: 2,
    updatedAt: now,
  };
}

function mockRemote(payload: Record<string, unknown>) {
  const fn = vi.fn(async () => ({
    ok: true,
    status: 200,
    statusText: "OK",
    json: async () => ({ choices: [{ message: { content: JSON.stringify(payload) } }] }),
  }));
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("local risk floor for remote AI", () => {
  it("refuses a remote verdict that is lower risk than the local engine", async () => {
    const engine = createAiEngine(ENV);
    const localAssessment = localTriage(makeAlert());
    expect(localAssessment.verdict).toBe("true_positive");

    mockRemote({
      verdict: "benign",
      confidence: 99,
      summary: "Remote claims this is harmless.",
      reasoning: [{ text: "Remote reasoning", evidenceIds: ["E1"] }],
      recommendations: [],
    });
    const result = await engine.triage(makeAlert());
    expect(result.verdict).toBe("true_positive");
    expect(result.confidence).toBe(localAssessment.confidence);
    expect(result.summary).toBe(localAssessment.summary);
    expect(result.recommendations.map((r) => r.kind)).toEqual(
      expect.arrayContaining(["block_ip", "disable_user", "isolate_host", "collect_forensics"]),
    );
    expect(result.engine).toBe("sable-local-rules-v2");
  });

  it("keeps the higher remote verdict when it raises risk, while preserving local actions and confidence floor", async () => {
    const alert = makeAlert();
    // Make local suspicious by using an unrecognized high-severity event
    alert.ruleGroups = ["syslog"];
    alert.ruleId = "99999";
    alert.ruleLevel = 10;
    alert.raw = { rule: { id: "99999", level: 10, groups: ["syslog"] } };
    const engine = createAiEngine(ENV);
    mockRemote({
      verdict: "true_positive",
      confidence: 55,
      summary: "Remote escalation.",
      reasoning: [{ text: "Remote reasoning", evidenceIds: ["E1"] }],
      recommendations: [{ kind: "block_ip", title: "Block 203.0.113.50", description: "block", target: "203.0.113.50", risk: "low" }],
    });
    const result = await engine.triage(alert);
    expect(result.verdict).toBe("true_positive");
    expect(result.confidence).toBeGreaterThanOrEqual(64);
    expect(result.recommendations.some((r) => r.kind === "escalate")).toBe(true);
    expect(result.recommendations.some((r) => r.kind === "block_ip")).toBe(true);
  });

  it("raises confidence and keeps local actions when verdict matches but remote is weaker", async () => {
    const local = {
      verdict: "suspicious" as const,
      confidence: 70,
      summary: "local",
      reasoning: [],
      recommendations: [
        { id: "rec-a", kind: "isolate_host" as const, title: "Isolate", description: "isolate", target: "host-1", risk: "high" as const, status: "pending" as const },
      ],
      engine: "local",
    };
    const remote = {
      verdict: "suspicious" as const,
      confidence: 40,
      summary: "remote",
      reasoning: [],
      recommendations: [],
    };
    const floored = applyLocalRiskFloor(local, remote);
    expect(floored.verdict).toBe("suspicious");
    expect(floored.confidence).toBe(70);
    expect(floored.recommendations.map((r) => r.kind)).toContain("isolate_host");
  });

  it("falls back to the local engine when the remote call fails", async () => {
    const engine = createAiEngine(ENV);
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network down"); }));
    const result = await engine.triage(makeAlert());
    expect(result.verdict).toBe("true_positive");
    expect(result.engine).toBe("local-fallback");
  });
});
