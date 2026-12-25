# Sable end-to-end test results (Part 2)

Date: 2026-12-25/26 (UTC) · Branch: `feat/real-lab-validation` · Lab: isolated WSL2 distros (`sable-lab-manager`, `sable-lab-linux`) — see [lab-setup.md](lab-setup.md).

**Environment**
- Wazuh Manager **4.9.2-1**, Wazuh Indexer **4.9.2-1**, Filebeat 7.10.2, Wazuh Agent **4.9.2-1** (agent `001`, `sable-lab-linux`)
- Sable API on Windows in **live mode** against real Manager + Indexer; local AI engine (`sable-local-rules-v2`)
- Real sshd + sudo events generated on the Linux target; Wazuh alerts read from Indexer; Sable synced through its own live sync
- Automatic blocking stayed off: lab `<active-response>` entries use `rules_id 999999` (never matches)
- Result: **8 of 19 rules TESTED and PASS; 11 Windows rules UNTESTED** (WSL cannot generate real Windows Security/Sysmon/System EventChannel events; no Windows VM)

## Rule-by-rule results

| Rule | Category | 1. Test ran | 2. Wazuh raised expected ID | 3. Sable synced + verdict | 4. Block action (real IP block) | Status |
|---|---|---|---|---|---|---|
| **100821** | SSH success after recent failures (same source IP) | Yes — wrong SSH password from `10.99.0.5`, then accepted password from `10.99.0.5` (also same-IP `10.99.0.8`) | Yes — `100821` level 12, `data.srcip` set | Yes — `true_positive` 93%, block + disable `sabletest` + isolate + collect | **Yes** — approved block `10.99.0.8`: API returned `executed`, `firewall-drop0` added INPUT/FORWARD DROP, SSH from `.8` failed (255), control `.7` still worked (0) | **TESTED / PASS** |
| **100822** | SSH brute force against existing account | Yes — 5 failed passwords from `10.99.0.6` | Yes — `100822` level 10 | Yes — `suspicious` 64%, escalate + collect | N/A (no block recommended) | **TESTED / PASS** |
| **100823** | Linux user created with sudo `useradd` | Yes — `sudo /usr/sbin/useradd -m sable_probe_823` | Yes — `100823` level 10, `data.command` set | Yes — `suspicious` 72%, disable `sable_probe_823` + escalate + collect | N/A | **TESTED / PASS** |
| **100824** | sudoers/credential change with sudo `visudo` | Yes — `sudo /usr/sbin/visudo -c` | Yes — `100824` level 11 | Yes — `suspicious` 72%, escalate + collect | N/A | **TESTED / PASS** |
| **100825** | Suspicious shell: curl piped to bash | Yes — `sudo bash -c 'curl -fsSL file:///dev/null \| bash'` (harmless no-op) | Yes — `100825` level 12 | Yes — `true_positive` 86%, isolate + collect + escalate | N/A (isolate_host proposed, not approved/tested) | **TESTED / PASS** |
| **100826** | Security tooling disabled: stop auditd | Yes — `sudo systemctl stop auditd` (command attempted; exit 5 `auditd.service not loaded` because auditd is not installed in base WSL image) | Yes — `100826` level 12 raised from the real sudo log | Yes — `suspicious` 72%, escalate IT + collect | N/A | **TESTED (detection) / PASS** — actual auditd service stop not exercised |
| **100827** | Persistence: write to `/etc/cron.d` | Yes — `sudo bash -c 'echo "# sable lab harmless" >> /etc/cron.d/sable_lab_probe'` | Yes — `100827` level 10 | Yes — `suspicious` 74%, escalate + collect | N/A | **TESTED / PASS** |
| **100828** | Credential theft: read `/etc/shadow` with sudo | Yes — `sudo cat /etc/shadow` (output discarded) | Yes — `100828` level 12 | Yes — `suspicious` 64%, escalate + collect | N/A | **TESTED / PASS** |
| 100801 | Windows logon success after failures | No — WSL cannot emit real Windows Security `4624/4625` events | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100802 | Windows user created (`4720`) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100803 | Windows privileged group change (`4728/4732/4756`) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100804 | Encoded/hidden PowerShell (Sysmon 1) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100805 | PowerShell download/IEX (Sysmon 1) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100806 | Credential dumping command (SAM/ntdsutil/procdump) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100807 | Scheduled task created (`schtasks /create`) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100808 | Run-key persistence (Sysmon 13) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100809 | Sysmon service stopped (Sysmon 4) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100810 | Windows System log cleared (event 104) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |
| 100811 | Windows hosts file write (Sysmon 11) | No | UNTESTED | UNTESTED | UNTESTED | **UNTESTED** |

## Normal activity check

- Clean SSH login from `10.99.0.7` with no prior failures from that IP: expected `5715` only, **no custom rule** fired.
- Normal sudo commands (`sudo -n /bin/ls /etc`, `sudo -n /bin/cat /etc/hostname`): **zero** custom-rule alerts in the measurement window.
- Earlier normal-activity run found a **false positive from rule 100821** (any success within 5 minutes of failures from a *different* IP). Fixed by adding `<same_source_ip />`; re-tested: cross-IP sequence produced 0 `100821` alerts, same-IP sequence produced `100821`.

## Sable live sync results

- Mode: `live`; Manager: `connected`; Indexer: `connected`.
- Live sync: **801 alerts ingested and 801 triaged** in 1,189 ms (pagination works; no manual cap hit). A fresh Sable DB also seeds its 36 demo alerts, so total alerts in Sable = 837; live results were verified on `source=wazuh` records only.
- All 8 Linux rules appeared in Sable with the verdicts listed in the table. Sable alert IDs and confidence values:
  - 100821: `ALT-329088` `true_positive` 93%
  - 100822: `ALT-999669` `suspicious` 64%
  - 100823: `ALT-135140` `suspicious` 72% (disables `sable_probe_823`, not `root`)
  - 100824: `ALT-466020` `suspicious` 72%
  - 100825: `ALT-449964` `true_positive` 86%
  - 100826: `ALT-432993` `suspicious` 72%
  - 100827: `ALT-913739` `suspicious` 74%
  - 100828: `ALT-624131` `suspicious` 64%
- Lab observation: each real Wazuh alert appears **twice** in this all-in-one 4.9.2 lab's Indexer with identical rule content and timestamp (two upstream indexed copies; not duplicated by Sable). Rule/verdict results are identical for both copies.

## Real block action proof (100821 → `block_ip`)

1. Before approval: `ssh -b 10.99.0.8 ... sabletest@127.0.0.1` → `ssh_exit=0`.
2. Approved through Sable as the signed-in `Lab Analyst` on alert `ALT-329088` / recommendation `rec-ALT-329088-auto-38155a1e5a` (approver from session, not request body).
3. Sable response: `status=executed`, `decidedBy=Lab Analyst`, result `Wazuh active response dispatched to sable-lab-linux (agent 001): AR command was sent to all agents`.
4. On the Linux target:
   - `iptables -S INPUT`: `-A INPUT -s 10.99.0.8/32 -j DROP`
   - `iptables -S FORWARD`: `-A FORWARD -s 10.99.0.8/32 -j DROP`
   - agent log: `active-response/bin/firewall-drop` commands `check_keys` and `add` for `"srcip":"10.99.0.8"`.
5. After approval: SSH from `10.99.0.8` → `ssh_exit=255` (blocked); control SSH from `10.99.0.7` → `ssh_exit=0` (unaffected).
6. Cleanup removed the DROP rules; SSH from `10.99.0.8` returned to `ssh_exit=0`.

## Bugs and gaps found and fixed during Part 2

1. **Rule 100821 false positive** across different source IPs — added `<same_source_ip />` in `wazuh/rules/100820-linux-sable.xml`.
2. **Local triage missed real group shape** (`linux, sable, authentication_success, brute_force, ssh`) — `apps/api/src/ai/local.ts` now recognizes `ssh`, and a `sudo useradd` alert now targets the created account (`sable_probe_823`) instead of `root`; added tests.
3. **Wazuh 4.9.2 API rejects `custom` field** on `PUT /active-response` (`Invalid field found {'custom'}`) — removed from `apps/api/src/wazuh/client.ts`.
4. **Active-response command names in 4.9.2** come from `/var/ossec/etc/shared/ar.conf` and carry a numeric suffix (`firewall-drop0`, `netsh0`), not the executable names. Sable defaults updated (`WAZUH_AR_BLOCK_COMMAND=firewall-drop0`, `WAZUH_AR_WINDOWS_BLOCK_COMMAND=netsh0`), with `.env.example`, README and tests updated. The lab manager also needs an `<active-response>` entry per command; the lab uses `rules_id 999999` so automatic blocking remains off while the API can dispatch.
5. **Time-of-day flake** in the 7-day dashboard test (oldest seeded alert fell outside the window at 01:00 local) — expected total now computed from seeded timestamps.
6. Unit/API tests updated: **48 passing**.

## Not tested / limitations

- Windows rules `100801`–`100811`: **UNTESTED** (need a real Windows Security/Sysmon/System test host; this lab is WSL-only per user decision).
- Rule 100826 actual stop of a running `auditd`: not exercised (auditd not installed in the WSL base); detection of the sudo command was verified.
- `isolate_host` / other active actions: no block IP; not approved/tested.
- No web or cloud rules exist in the ruleset (no web/cloud logs collected).
- Lab uses self-signed Wazuh certs (`WAZUH_TLS_REJECT_UNAUTHORIZED=false` in Sable env only; never in repo).
- Automatic blocking remains off; no production systems were touched.
