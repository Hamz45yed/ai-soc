# Sable WSL test lab (Part 1)

Built for the real-attack validation on branch `feat/real-lab-validation`. Nothing outside WSL was installed or changed; no passwords or keys are stored in this repo.

## Host findings

- HP OMEN laptop, Windows 11 Home build 26300, AMD Ryzen AI 9 365 (10C/20T), 31 GB RAM, 638 GB free on C:.
- Windows shell is **not administrator**.
- WSL 3.0.5 works; `Ubuntu-24.04` (Ubuntu 24.04.5) with passwordless sudo user `laya`.
- Inside WSL: no `/dev/kvm`, no Docker/QEMU; networking is NAT. WSL distros share the WSL network address (`172.22.21.26`) and reach services via `127.0.0.1`.

## Distros (both isolated clones of `Ubuntu-24.04`, systemd enabled)

### `sable-lab-manager` — Wazuh server, version 4.9.2

Installed with the official Wazuh 4.9.2 assistant (lab only):

- `wazuh-manager 4.9.2-1`
- `wazuh-indexer 4.9.2-1` (Indexer listens on `0.0.0.0:9200` so Sable on Windows can reach it)
- `wazuh-dashboard 4.9.2-1` (optional UI, port 443)
- `filebeat 7.10.2` (ships alerts to `wazuh-alerts-*`)
- `jq` for lab queries

Configuration notes:

- Stock local rules were backed up to `/root/lab-backup/rules-original`.
- Sable's custom rules `wazuh/rules/*.xml` were copied to `/var/ossec/etc/rules/` and validated with `wazuh-analysisd -t`.
- `wazuh-manager.service` under WSL systemd kept restarting; the unit is disabled and the manager is started manually with `/var/ossec/bin/wazuh-control start` (stable while the distro runs).
- Installer-generated credentials live only inside the distro at `/root/lab-secrets/` (`env.sh` with Indexer/API users; full list in `/root/lab-secrets/wazuh-install-files/wazuh-passwords.txt`). The installer tarball is also at `/home/laya/wazuh-install-files.tar`. Do not commit them.
- Reachable from Windows on `127.0.0.1`: 9200 (Indexer), 55000 (Manager API), 1514/1515 (agent), 443 (dashboard).

Start after a WSL restart (as root):

```bash
systemctl start wazuh-indexer filebeat wazuh-dashboard
/var/ossec/bin/wazuh-control start
```

### `sable-lab-linux` — Linux test target

Installed:

- `wazuh-agent 4.9.2-1` — enrolled as agent `001`, name `sable-lab-linux`, manager `127.0.0.1`
- `openssh-server`, `rsyslog`, `sudo`, `iptables`, `sshpass`, `jq`

Configured for testing:

- Agent monitors `/var/log/auth.log` (syslog) for sshd/sudo events.
- Throwaway lab user `sabletest` with password auth and NOPASSWD sudo (`/etc/sudoers.d/sablelab`).
- Test source IP alias `10.99.0.5/32` on `lo` (a non-loopback source for the block test).
- Active response is enabled on the agent (`<disabled>no</disabled>`).

Start after a WSL restart (as root):

```bash
ip addr replace 10.99.0.5/32 dev lo
systemctl start rsyslog ssh wazuh-agent
```

## Active-response lab configuration

- Wazuh 4.9.2 API command names come from `/var/ossec/etc/shared/ar.conf`; with this config they are **`firewall-drop0`** (Linux) and **`netsh0`** (Windows), while the executables are `firewall-drop` and `netsh.exe`.
- To register them for API use without enabling automatic blocking, the lab manager `ossec.conf` has two `<active-response>` blocks with `<rules_id>999999</rules_id>` (a rule ID that can never match): one for `firewall-drop`, one for `netsh`.
- Sable defaults were updated to `WAZUH_AR_BLOCK_COMMAND=firewall-drop0` and `WAZUH_AR_WINDOWS_BLOCK_COMMAND=netsh0`.

## Snapshots (clean, pre-attack)

Note: these snapshots were taken before Part 2 attacks. They contain the original rule file without the 100821 `same_source_ip` fix and the stock manager config before the `<active-response>` lab blocks. To reuse them, restore, then reload current `wazuh/rules/*.xml` and add the two active-response blocks above.

Stop WSL distros cleanly, then archives are kept outside the repo:

- `C:\Users\xxham\wsl-labs\snapshots\sable-lab-manager-clean.tar` — 15.7 GB
- `C:\Users\xxham\wsl-labs\snapshots\sable-lab-linux-clean.tar` — 6.33 GB
- Base distro image: `C:\Users\xxham\wsl-labs\base-ubuntu-24.04.tar` — 6.22 GB

Restore a distro to its clean snapshot (only when needed; replace `<name>`):

```powershell
wsl --terminate <name>
wsl --unregister <name>
wsl --import <name> C:\Users\xxham\wsl-labs\<name> C:\Users\xxham\wsl-labs\snapshots\<name>-clean.tar --version 2
```

Restore `sable-lab-manager` first, start Indexer, then restore/start `sable-lab-linux` so the agent reconnects.

## What the lab can and cannot test

- **Linux rules 100821–100828**: fully testable here with real sshd/sudo events, Wazuh alerts, Sable sync/triage, and `firewall-drop` active response against `10.99.0.5`.
- **Windows rules 100801–100811**: **not testable in this WSL-only lab.** They depend on real Windows Security/Sysmon/System EventChannel events, which do not exist in Linux WSL. No Windows VM was requested, so these stay **UNTESTED** unless a Windows test machine is added later.
- No web or cloud rules exist because no web/cloud logs are collected.

## Cost

$0 — all components are open source; no cloud services or paid software.
