# Windows Event Log Threat Detector

A Python-based security tool that analyzes Windows event logs to detect failed login activity, brute-force success patterns, and privileged logon events.

## Features

- Detects repeated failed login attempts
- Identifies successful logins after repeated failures
- Flags privileged logon activity
- Simulates Windows event monitoring used in SOC environments

## Event IDs Covered

- `4625` Failed logon
- `4624` Successful logon
- `4672` Special privileges assigned to new logon

## Skills Demonstrated

- Python scripting
- Windows event log analysis
- Threat detection logic
- SOC investigation workflow
- Security automation

## Author

Tylesha Alexander