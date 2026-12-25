# Wazuh rules and lab testing

Custom detection rules for the hosts Sable was built around: **Windows** (Security, Sysmon, System channels) and **Linux** (SSHD, sudo). No web or cloud rules are included because no web/cloud logs are collected.

## Rules

- `rules/100800-windows-sable.xml` — 100801..100811
- `rules/100820-linux-sable.xml` — 100821..100828
- `rules/tests/samples.json` — one matching and one non-matching sample log for every rule
- `rules/tests/run-logtest.mjs` — feeds the samples to `wazuh-logtest` and fails on any mismatch

All IDs are `100800+` (unused by the stock Wazuh 4.9.2 ruleset; the CI job checks this before loading). Built-in rules are never edited or duplicated; custom rules build on built-ins such as 5715/5760 (SSHD), 5402/5407 (sudo), 60106/60109/60113/60122 (Windows Security), 61603/61606/61615 and `sysmon_event_11` (Sysmon), 60002 (System channel).

Reviewed `https://github.com/socfortress/Wazuh-Rules` for topic coverage only. **No licence file exists in that repository** (the README shows an MIT badge whose link points to a help desk URL), so no XML was copied from it. The rules here are original.

## Test in the lab (wazuh-logtest)

Local Windows has no Wazuh manager / Docker / WSL admin rights, so testing runs on a GitHub Actions Ubuntu runner via `.github/workflows/wazuh-rules.yml`:

1. Installs `wazuh-manager=4.9.2-1` (lab runner only).
2. **Backs up** existing `/var/ossec/etc/rules` to `/tmp/wazuh-rules-backup-*`.
3. Verifies no custom ID collides with `/var/ossec/ruleset/rules`.
4. Copies only `wazuh/rules/*.xml` into `/var/ossec/etc/rules/`, validates with `wazuh-analysisd -t`.
5. Runs every sample through `wazuh-logtest` via `rules/tests/run-logtest.mjs`.

To run on your own lab manager: back up `/var/ossec/etc/rules`, copy the two XML files, then `sudo /var/ossec/bin/wazuh-analysisd -t` and `sudo -E node wazuh/rules/tests/run-logtest.mjs`. Nothing in this repo enables automatic blocking; response actions still require a signed-in analyst's approval.
