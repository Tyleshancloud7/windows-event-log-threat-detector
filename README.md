# Windows Event Log Threat Detector
<img width="1028" height="384" alt="Image 3-11-26 at 7 37 PM" src="https://github.com/user-attachments/assets/cc57cd90-fcbd-4df5-9eaf-114eec8d7a70" />



A Python-based security tool that analyzes Windows event logs to detect failed login activity, brute-force success patterns, and privileged logon events.

## Features

<img width="1006" height="440" alt="Image 3-11-26 at 7 27 PM" src="https://github.com/user-attachments/assets/717c67e0-9a7c-4e6b-8960-89e5231c468a" />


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
