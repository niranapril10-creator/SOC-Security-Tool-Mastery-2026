import pandas as pd


def load_logs(file_path="sample_logs.csv"):
    try:
        df = pd.read_csv(file_path)
        df["timestamp"] = pd.to_datetime(
            df["timestamp"], errors="coerce"
        )
        return df.dropna(subset=["timestamp"])

    except Exception as e:
        print("Error loading logs:", e)
        return pd.DataFrame()


def detect_threats(df):

    alerts = []

    if df.empty:
        return alerts

    # Rule 1: Repeated failed login attempts
    failed_logins = df[
        df["status"].astype(str).str.lower() == "failed"
    ]

    login_counts = failed_logins.groupby(
        ["source_ip", "username"]
    ).size()

    for (ip, username), count in login_counts.items():

        if count >= 3:
            alerts.append({
                "Alert": "Repeated Failed Login Attempts",
                "Source IP": ip,
                "Username": username,
                "Occurrences": int(count),
                "Severity": "High",
                "Recommendation":
                    "Investigate authentication logs and review account activity."
            })

    # Rule 2: Malware detection
    malware_events = df[
        (df["event_type"].astype(str).str.lower() == "malware") &
        (df["status"].astype(str).str.lower() == "detected")
    ]

    for _, row in malware_events.iterrows():

        alerts.append({
            "Alert": "Malware Detection",
            "Source IP": row["source_ip"],
            "Username": row["username"],
            "Occurrences": 1,
            "Severity": "Critical",
            "Recommendation":
                "Investigate the endpoint and follow malware containment procedures."
        })

    # Rule 3: Blocked network connections
    blocked_events = df[
        df["status"].astype(str).str.lower() == "blocked"
    ]

    for _, row in blocked_events.iterrows():

        alerts.append({
            "Alert": "Blocked Network Connection",
            "Source IP": row["source_ip"],
            "Username": row["username"],
            "Occurrences": 1,
            "Severity": row["severity"],
            "Recommendation":
                "Review firewall logs and verify whether the connection was expected."
        })

    # Rule 4: Multiple failed logins from one IP
    unique_failed_ips = failed_logins.groupby(
        "source_ip"
    ).size()

    for ip, count in unique_failed_ips.items():

        if count >= 5:

            alerts.append({
                "Alert": "Potential Brute Force Activity",
                "Source IP": ip,
                "Username": "Multiple/Associated Accounts",
                "Occurrences": int(count),
                "Severity": "High",
                "Recommendation":
                    "Correlate authentication events and investigate the source IP."
            })

    return alerts


def get_statistics(df, alerts):

    if df.empty:
        return {
            "Total Events": 0,
            "Successful Logins": 0,
            "Failed Logins": 0,
            "Malware Events": 0,
            "Total Alerts": len(alerts)
        }

    status = df["status"].astype(str).str.lower()
    event_type = df["event_type"].astype(str).str.lower()

    return {
        "Total Events": len(df),

        "Successful Logins":
            int((status == "success").sum()),

        "Failed Logins":
            int((status == "failed").sum()),

        "Malware Events":
            int((event_type == "malware").sum()),

        "Total Alerts": len(alerts)
    }


if __name__ == "__main__":

    logs = load_logs()

    alerts = detect_threats(logs)

    statistics = get_statistics(logs, alerts)

    print("\n========== SOC ANALYSIS RESULTS ==========")

    for key, value in statistics.items():
        print(f"{key}: {value}")

    print("\n========== SECURITY ALERTS ==========")

    for alert in alerts:
        print(alert)