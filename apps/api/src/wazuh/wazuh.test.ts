import { describe, expect, it } from "vitest";
import { resolveWazuhConfig, safeOrigin } from "./config.js";
import { alertIdForDoc, mapManagerStatus, parseIndexerHit, parseManagerAgent } from "./parse.js";

const NOW = "2026-12-24T18:00:00.000Z";

describe("Wazuh adapter parsing", () => {
  it("maps Wazuh rule levels to severity", () => {
    const base = {
      _index: "wazuh-alerts-4.x-2026.12.24",
      _id: "doc-1",
      _source: {
        "@timestamp": NOW,
        rule: { id: "5715", level: 12, description: "sshd: authentication success", groups: ["syslog", "sshd"] },
        agent: { id: "001", name: "jumphost-01", ip: "10.20.1.5" },
        data: { srcip: "185.220.101.47" },
        full_log: "Dec 24 18:00:00 jumphost-01 sshd[123]: Accepted password for svc_deploy from 185.220.101.47",
      },
    };
    const critical = parseIndexerHit(base, NOW);
    expect(critical.severity).toBe("critical");
    expect(critical.verdict).toBe("untriaged");
    expect(critical.status).toBe("new");
    expect(critical.source).toBe("wazuh");
    expect(critical.agentName).toBe("jumphost-01");
    expect(critical.evidence).toHaveLength(2);
    expect(critical.evidence[1].indicator).toBe("185.220.101.47");
    expect((critical.raw.data as { srcip: string }).srcip).toBe("185.220.101.47");
    expect(critical.mitre.some((item) => item.id === "T1078")).toBe(true);
    expect(critical.id).toMatch(/^ALT-\d{6}$/);
    expect(alertIdForDoc(base)).toBe(critical.id);

    const medium = parseIndexerHit(
      { ...base, _id: "doc-2", _source: { ...base._source, rule: { id: "550", level: 7, description: "Integrity checksum changed", groups: ["ossec", "syscheck"] } } },
      NOW,
    );
    expect(medium.severity).toBe("medium");
    expect(medium.mitre.some((item) => item.id === "T1562")).toBe(true);

    const low = parseIndexerHit(
      { ...base, _id: "doc-3", _source: { ...base._source, rule: { id: "100", level: 3, description: "Noisy low-level alert" } } },
      NOW,
    );
    expect(low.severity).toBe("low");
  });

  it("prefers the MITRE tags Wazuh provides when present", () => {
    const alert = parseIndexerHit(
      {
        _index: "wazuh-alerts",
        _id: "doc-4",
        _source: {
          "@timestamp": NOW,
          rule: {
            id: "100201",
            level: 10,
            description: "Encoded PowerShell",
            groups: ["windows", "sysmon"],
            mitre: { id: ["T1059.001"], tactic: ["Execution"], technique: ["PowerShell"] },
          },
          agent: { id: "005", name: "fin-laptop-14", ip: "10.40.12.114" },
        },
      },
      NOW,
    );
    expect(alert.mitre).toEqual([{ tactic: "Execution", technique: "PowerShell", id: "T1059.001" }]);
    expect(alert.evidence[1].kind).toBe("process");
  });

  it("maps manager agents and statuses", () => {
    expect(mapManagerStatus("active")).toBe("connected");
    expect(mapManagerStatus("disconnected")).toBe("disconnected");
    expect(mapManagerStatus("pending")).toBe("pending");
    expect(mapManagerStatus("never_connected")).toBe("pending");
    expect(mapManagerStatus(undefined)).toBe("disconnected");

    const agent = parseManagerAgent(
      {
        id: "004",
        name: "db-prod-01",
        ip: "10.20.8.21",
        os: { name: "Ubuntu", version: "22.04", platform: "ubuntu" },
        version: "Wazuh v4.9.2",
        status: "active",
        group: ["default", "database"],
        lastKeepAlive: NOW,
        node_name: "node-01",
        dateAdd: "2026-01-01T00:00:00Z",
      },
      NOW,
    );
    expect(agent).toMatchObject({
      id: "004",
      name: "db-prod-01",
      status: "connected",
      groups: ["default", "database"],
      nodeName: "node-01",
    });
  });
});

describe("Wazuh configuration", () => {
  it("defaults to the demo feed when nothing is configured", () => {
    const config = resolveWazuhConfig({});
    expect(config.live).toBe(false);
    expect(config.requestedMode).toBe("auto");
    expect(config.activeResponse.blockCommand).toBe("firewall-drop0");
  });

  it("switches to live mode in auto when the indexer is configured", () => {
    const config = resolveWazuhConfig({
      WAZUH_INDEXER_URL: "https://127.0.0.1:9200/",
      WAZUH_INDEXER_USER: "admin",
      WAZUH_INDEXER_PASSWORD: "secret",
      WAZUH_SYNC_LIMIT: "500",
      WAZUH_SYNC_LOOKBACK_HOURS: "6",
    });
    expect(config.live).toBe(true);
    expect(config.indexer.configured).toBe(true);
    expect(config.indexer.url).toBe("https://127.0.0.1:9200");
    expect(config.syncLimit).toBe(200);
    expect(config.lookbackHours).toBe(6);
  });

  it("configures auto-sync and the Windows active-response command", () => {
    const config = resolveWazuhConfig({
      WAZUH_SYNC_INTERVAL_SECONDS: "60",
      WAZUH_AR_WINDOWS_BLOCK_COMMAND: "netsh0",
    });
    expect(config.syncIntervalSeconds).toBe(60);
    expect(config.activeResponse.windowsBlockCommand).toBe("netsh0");
    expect(config.activeResponse.blockCommand).toBe("firewall-drop0");
    expect(resolveWazuhConfig({}).syncIntervalSeconds).toBe(300);
    expect(resolveWazuhConfig({ WAZUH_SYNC_INTERVAL_SECONDS: "0" }).syncIntervalSeconds).toBe(0);
    expect(resolveWazuhConfig({ WAZUH_SYNC_INTERVAL_SECONDS: "1" }).syncIntervalSeconds).toBe(30);
    expect(resolveWazuhConfig({ WAZUH_AR_WINDOWS_BLOCK_COMMAND: "  " }).activeResponse.windowsBlockCommand).toBeNull();
  });

  it("never treats demo mode as live even when credentials exist", () => {
    const config = resolveWazuhConfig({
      WAZUH_MODE: "demo",
      WAZUH_INDEXER_URL: "https://127.0.0.1:9200",
      WAZUH_INDEXER_USER: "admin",
      WAZUH_INDEXER_PASSWORD: "secret",
    });
    expect(config.live).toBe(false);
    expect(safeOrigin("https://user:pass@example.test:9200/path")).toBe("https://example.test:9200");
  });
});
