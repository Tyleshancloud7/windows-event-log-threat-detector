import json
from collections import defaultdict

FAILED_LOGIN_EVENT = 4625
SUCCESSFUL_LOGIN_EVENT = 4624
PRIVILEGED_LOGON_EVENT = 4672
BRUTE_FORCE_THRESHOLD = 3


def detect_threats(events):
    failed_logins = defaultdict(int)
    detections = []

    for event in events:
        ip = event["ip"]
        event_id = event["event_id"]
        user = event["user"]

        if event_id == FAILED_LOGIN_EVENT:
            failed_logins[ip] += 1

        if event_id == SUCCESSFUL_LOGIN_EVENT and failed_logins[ip] >= BRUTE_FORCE_THRESHOLD:
            detections.append({
                "type": "Brute Force Success",
                "ip": ip,
                "user": user,
                "details": f"Successful login after {failed_logins[ip]} failed attempts"
            })

        if event_id == PRIVILEGED_LOGON_EVENT:
            detections.append({
                "type": "Privileged Logon Detected",
                "ip": ip,
                "user": user,
                "details": "Special privileges assigned to new logon"
            })

    return detections


def main():
    with open("windows_logs.json", "r") as f:
        events = json.load(f)

    detections = detect_threats(events)

    print("\nWINDOWS EVENT LOG THREAT DETECTION RESULTS")
    print("=" * 50)

    if not detections:
        print("No suspicious activity detected")
        return

    for detection in detections:
        print(f"\nThreat Type: {detection['type']}")
        print(f"User: {detection['user']}")
        print(f"IP Address: {detection['ip']}")
        print(f"Details: {detection['details']}")


if __name__ == "__main__":
    main()