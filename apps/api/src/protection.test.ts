import { describe, expect, it } from "vitest";
import {
  buildProtectionConfig,
  isProtectedIp,
  isProtectedTarget,
  isProtectedTargetSync,
} from "./protection.js";

describe("never-block list", () => {
  it("always protects loopback, link-local, multicast and unspecified addresses", () => {
    expect(isProtectedIp("127.0.0.1", [])).toBe(true);
    expect(isProtectedIp("127.12.34.56", [])).toBe(true);
    expect(isProtectedIp("169.254.169.254", [])).toBe(true);
    expect(isProtectedIp("224.0.0.251", [])).toBe(true);
    expect(isProtectedIp("0.0.0.0", [])).toBe(true);
    expect(isProtectedIp("255.255.255.255", [])).toBe(true);
    expect(isProtectedIp("::1", [])).toBe(true);
    expect(isProtectedIp("fe80::1", [])).toBe(true);
    expect(isProtectedIp("ff02::fb", [])).toBe(true);
    expect(isProtectedIp("185.220.101.47", [])).toBe(false);
  });

  it("protects configured IPs and CIDR ranges", () => {
    const entries = ["203.0.113.10", "198.51.100.0/24", "2001:db8::/32"];
    expect(isProtectedIp("203.0.113.10", entries)).toBe(true);
    expect(isProtectedIp("203.0.113.11", entries)).toBe(false);
    expect(isProtectedIp("198.51.100.200", entries)).toBe(true);
    expect(isProtectedIp("198.51.100.0", entries)).toBe(true);
    expect(isProtectedIp("198.51.101.1", entries)).toBe(false);
    expect(isProtectedIp("2001:db8::dead:beef", entries)).toBe(true);
    expect(isProtectedIp("2001:db9::1", entries)).toBe(false);
  });

  it("merges category env lists, local interfaces, DNS servers and Wazuh hosts", () => {
    const config = buildProtectionConfig(
      {
        SABLE_NEVER_BLOCK_IPS: "203.0.113.10, 198.51.100.0/24",
        SABLE_MANAGER_IPS: "192.0.2.50",
        SABLE_GATEWAY_IPS: "192.0.2.1",
        SABLE_DNS_IPS: "192.0.2.53",
        SABLE_ADMIN_IPS: "192.0.2.99",
        WAZUH_API_URL: "https://wazuh-manager.internal:55000",
        WAZUH_INDEXER_URL: "https://192.0.2.60:9200",
      },
      {
        interfaces: () => ({
          Ethernet: [{ address: "10.20.1.50", netmask: "255.255.255.0", family: "IPv4", mac: "", internal: false, cidr: "10.20.1.50/24" }],
        }),
        dnsServers: () => ["10.20.1.1"],
      },
    );
    expect(config.entries).toEqual(
      expect.arrayContaining([
        "203.0.113.10",
        "198.51.100.0/24",
        "192.0.2.50",
        "192.0.2.1",
        "192.0.2.53",
        "192.0.2.99",
        "192.0.2.60",
        "10.20.1.50",
        "10.20.1.1",
      ]),
    );
    expect(config.hostnames).toContain("wazuh-manager.internal");
    expect(isProtectedTargetSync("wazuh-manager.internal", config)).toBe(true);
    expect(isProtectedTargetSync("192.0.2.50", config)).toBe(true);
    expect(isProtectedTargetSync("10.20.1.1", config)).toBe(true);
    expect(isProtectedTargetSync("185.220.101.47", config)).toBe(false);
  });

  it("resolves configured manager hostnames before deciding", async () => {
    const config = buildProtectionConfig({ WAZUH_API_URL: "https://wazuh.lab.example:55000" }, { skipSystem: true });
    expect(config.hostnames).toEqual(["wazuh.lab.example"]);
    expect(isProtectedTargetSync("192.0.2.7", config)).toBe(false);
    expect(
      await isProtectedTarget("192.0.2.7", config, {
        lookupHostname: async () => ["192.0.2.7"],
      }),
    ).toBe(true);
    expect(
      await isProtectedTarget("185.220.101.47", config, {
        lookupHostname: async () => ["192.0.2.7"],
      }),
    ).toBe(false);
  });
});
