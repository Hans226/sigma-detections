# sigma-detections

![Validate](https://github.com/Hans226/sigma-detections/actions/workflows/validate.yml/badge.svg)

Sigma detection rules for Windows Security events, mapped to MITRE ATT&CK v19. Companion to [windows-event-analyzer](https://github.com/Hans226/windows-event-analyzer): the same detections, expressed in a SIEM-independent format.

## Rules
| Rule | Event ID | ATT&CK | Level |
|---|---|---|---|
| Security audit log cleared | 1102 | T1685.005 | high |
| Local user account created | 4720 | T1136.001 | medium |
| User added to local Administrators | 4732 | T1098 | high |

## Usage
```bash
pip install sigma-cli
sigma plugin install splunk
sigma check rules
sigma convert -t splunk -p splunk_windows rules/windows/
```

## Example: converted Splunk queries
```
source="WinEventLog:Security" EventCode=1102
source="WinEventLog:Security" EventCode=4720
source="WinEventLog:Security" EventCode=4732 TargetSid="S-1-5-32-544"
```

## Design notes
- The Administrators rule matches the group SID (`S-1-5-32-544`) instead of the name, because the name is localized (e.g. "Administratorzy" on Polish Windows).
- Field names such as `TargetSid` depend on how a SIEM parses Windows logs, so mappings should be verified in the target environment.
- Clearing the Windows event log was remapped in ATT&CK v19 (T1070.001 was replaced by T1685.005), which `sigma check` flagged in the first version of the rule.
- Tactic tags use hyphens (e.g. `attack.privilege-escalation`) because that is the form accepted by the validator in sigma-cli 4.1.2.
- Rules are validated on every push with GitHub Actions.

## Limitations
- Single-event rules only, no threshold or time-window logic yet
- Not tested against a live SIEM

## Ideas for improvement
- Brute-force detection as a Sigma correlation rule (many 4625 in a short time)
- Rules for Linux auth logs (SSH brute force)
- Test each rule against sample events