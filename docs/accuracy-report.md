# Local triage accuracy report

Generated from `apps/api/src/ai/accuracy.test.ts` on the deterministic local engine (`sable-local-rules-v2`) using **26 labelled alerts** (19 bad / needing review, 7 good / expected benign).

## Overall

| Metric | Result |
| --- | --- |
| Labelled alerts | 26 (19 bad, 7 good) |
| Correct (binary: attack/review flagged vs benign) | 23 / 26 (**88.5%**) |
| Missed attacks (bad labelled benign / false_positive) | **0** |
| False alarms (good labelled suspicious / true_positive) | **3** |
| Exact verdicts on bad alerts | true_positive / suspicious as listed below; 0 downgraded |

Re-run with:

```bash
cd apps/api && npx vitest run src/ai/accuracy.test.ts --reporter=verbose
```

## Bad alerts (19) — all flagged

| ID | Category | Local verdict |
| --- | --- | --- |
| 100001 | SSH success after failures | true_positive |
| 100002 | SSH brute force in progress | suspicious |
| 100003 | Encoded PowerShell | true_positive |
| 100004 | PowerShell download / IEX | true_positive |
| 100005 | LSASS credential access | true_positive |
| 100006 | DCSync | true_positive |
| 100007 | Kerberoasting | suspicious |
| 100008 | Remote script piped to shell | true_positive |
| 100009 | Cloud root console login | suspicious |
| 100010 | Ransomware staging | suspicious |
| 100011 | Rootkit | suspicious |
| 100012 | Privileged container / Kubernetes risk | suspicious |
| 100013 | New account / admin change | suspicious |
| 100014 | Persistence | suspicious |
| 100015 | Defender disabled | suspicious |
| 100016 | Unapproved config change | suspicious |
| 100017 | Vulnerable package exposure | suspicious |
| 100018 | Web attack | true_positive |
| 100019 | Unknown high-severity event | suspicious |

**Missed attacks: none.**

## Good alerts (7)

| ID | Category | Local verdict | Outcome |
| --- | --- | --- | --- |
| 100020 | Agent hygiene | benign | correct |
| 100021 | Certificate expiry monitoring | benign | correct |
| 100022 | Structured internal scanner noise | false_positive | correct |
| 100023 | Structured approved configuration rollout | benign | correct |
| 100024 | Normal SSH successful login (no failures) | suspicious (56%) | **false alarm** |
| 100025 | Normal sudo command (`/bin/ls -la /var/log`) | suspicious (56%) | **false alarm** |
| 100026 | Routine low-severity syslog event | suspicious (56%) | **false alarm** |

**False alarms: 3** — all from the conservative low-signal fallback, which returns `suspicious` for unrecognized low-severity events rather than dismissing them. They are tracked by the test (`falseAlarms <= 3`, `accuracy >= 85%`) so any regression fails.

## Notes / limits

- This is a small synthetic labelled set for regression, not a field benchmark.
- The local engine deliberately prefers a cautious `suspicious` verdict on low-signal alerts (0 missed attacks, 3 low-severity false alarms).
- Remote AI results are additionally floored by the local engine's risk verdict, confidence and actions (`applyLocalRiskFloor`), so a remote model cannot reduce these results below the local baseline.
- Windows detection rules stay **UNTESTED** in the real lab (WSL cannot emit real Windows EventChannel/Sysmon events).
