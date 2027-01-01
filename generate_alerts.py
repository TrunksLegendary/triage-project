"""Make a small set of fake security alerts, each labelled as a real threat or noise."""

import json
import random
from datetime import datetime, timedelta, timezone

random.seed(42)  # same alerts every time, apart from the dates

USERS = ["jsmith", "mgarcia", "rpatel", "klee", "svc-backup-job", "svc-ci-runner", "admin-break-glass"]
ASSETS = ["web-prod-01", "web-prod-02", "db-primary", "vpn-gateway-1", "build-runner-3", "s3-data-lake", "k8s-node-7"]
SOURCE_IPS_INTERNAL = [f"10.0.1.{i}" for i in range(1, 50)]
SOURCE_IPS_EXTERNAL = [f"185.220.101.{i}" for i in range(1, 30)]
COUNTRIES_NORMAL = ["US", "US", "US", "CA"]
COUNTRIES_UNUSUAL = ["RU", "CN", "KP", "IR", "NG"]


def ts(days_ago=0, hour=None):
    base = datetime.now(timezone.utc) - timedelta(days=days_ago)
    if hour is not None:
        base = base.replace(hour=hour, minute=random.randint(0, 59))
    return base.isoformat().replace("+00:00", "Z")


def alert_failed_logins_benign():
    """Someone mistypes their password a few times at work."""
    user = random.choice(USERS[:4])
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=random.randint(9, 17)),
        "rule_name": "Repeated Failed Authentication",
        "severity": "medium",
        "source": "okta",
        "source_ip": random.choice(SOURCE_IPS_INTERNAL),
        "user": user,
        "asset": "sso-portal",
        "raw_message": f"User {user} failed authentication 3 times within 5 minutes from internal IP, "
                        f"followed by a successful login.",
        "country": random.choice(COUNTRIES_NORMAL),
        "ground_truth": "false_positive",
        "ground_truth_reason": "Internal IP, business hours, eventual successful login. Classic fat-finger pattern.",
    }


def alert_failed_logins_malicious():
    """Brute force or credential stuffing from an unusual location."""
    user = random.choice(USERS)
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=random.choice([1, 2, 3, 23])),
        "rule_name": "Repeated Failed Authentication",
        "severity": "high",
        "source": "okta",
        "source_ip": random.choice(SOURCE_IPS_EXTERNAL),
        "user": user,
        "asset": "sso-portal",
        "raw_message": f"User {user} failed authentication 14 times within 3 minutes from external IP "
                        f"in an unusual geolocation, no successful login.",
        "country": random.choice(COUNTRIES_UNUSUAL),
        "ground_truth": "true_positive",
        "ground_truth_reason": "External IP, off-hours, high attempt count, unusual geo, no success. Likely brute force / credential stuffing.",
    }


def alert_iam_privilege_change_benign():
    """Routine change by the CI account."""
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=random.randint(2, 4)),
        "rule_name": "IAM Policy Modification",
        "severity": "medium",
        "source": "aws_cloudtrail",
        "source_ip": random.choice(SOURCE_IPS_INTERNAL),
        "user": "svc-ci-runner",
        "asset": "aws-iam",
        "raw_message": "svc-ci-runner attached policy 'ReadOnlyAccess-DataLake' to role "
                        "'ci-deploy-role' as part of scheduled Terraform apply.",
        "country": "US",
        "ground_truth": "false_positive",
        "ground_truth_reason": "Known CI service account, scheduled deployment window, least-privilege read-only policy attached.",
    }


def alert_iam_privilege_change_malicious():
    """Someone makes themselves an admin with no change ticket."""
    user = random.choice(USERS[:4])
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=random.choice([0, 1, 22, 23])),
        "rule_name": "IAM Policy Modification",
        "severity": "critical",
        "source": "aws_cloudtrail",
        "source_ip": random.choice(SOURCE_IPS_EXTERNAL),
        "user": user,
        "asset": "aws-iam",
        "raw_message": f"{user} attached policy 'AdministratorAccess' to their own IAM user outside of any "
                        f"scheduled change window, no associated change ticket.",
        "country": random.choice(COUNTRIES_UNUSUAL),
        "ground_truth": "true_positive",
        "ground_truth_reason": "Self-privilege-escalation to admin, off-hours, no change ticket, unusual source IP. High-confidence IAM abuse.",
    }


def alert_data_exfil_benign():
    """The nightly backup."""
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=3),
        "rule_name": "Large Outbound Data Transfer",
        "severity": "medium",
        "source": "cloudwatch",
        "source_ip": random.choice(SOURCE_IPS_INTERNAL),
        "user": "svc-backup-job",
        "asset": "s3-data-lake",
        "raw_message": "svc-backup-job transferred 480GB to offsite backup S3 bucket during scheduled "
                        "nightly backup window.",
        "country": "US",
        "ground_truth": "false_positive",
        "ground_truth_reason": "Known backup service account, scheduled window, destination is the documented offsite backup bucket.",
    }


def alert_data_exfil_malicious():
    """A person copies data from the main database to an unknown address."""
    user = random.choice(USERS[:4])
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=random.choice([0, 1, 2, 23])),
        "rule_name": "Large Outbound Data Transfer",
        "severity": "high",
        "source": "cloudwatch",
        "source_ip": random.choice(SOURCE_IPS_EXTERNAL),
        "user": user,
        "asset": "db-primary",
        "raw_message": f"{user}'s session transferred 12GB from db-primary to an external, "
                        f"previously unseen IP address over a 9-minute window.",
        "country": random.choice(COUNTRIES_UNUSUAL),
        "ground_truth": "true_positive",
        "ground_truth_reason": "Human user account accessing primary DB directly, off-hours, unknown destination IP. Strong exfiltration indicator.",
    }


def alert_port_scan_benign():
    """The internal vulnerability scanner doing its weekly scan."""
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=2),
        "rule_name": "Port Scan Detected",
        "severity": "low",
        "source": "ids",
        "source_ip": "10.0.1.5",
        "user": "N/A",
        "asset": "web-prod-01",
        "raw_message": "10.0.1.5 (known vuln-scanner-prod) scanned ports 1-1024 on web-prod-01 "
                        "and web-prod-02 during scheduled weekly scan window.",
        "country": "US",
        "ground_truth": "false_positive",
        "ground_truth_reason": "Source IP is the documented internal vulnerability scanner, scheduled scan window, expected target hosts.",
    }


def alert_port_scan_malicious():
    """An outside address scanning every port on several hosts."""
    return {
        "alert_id": None,
        "timestamp": ts(days_ago=random.randint(0, 5), hour=random.randint(0, 23)),
        "rule_name": "Port Scan Detected",
        "severity": "high",
        "source": "ids",
        "source_ip": random.choice(SOURCE_IPS_EXTERNAL),
        "user": "N/A",
        "asset": random.choice(ASSETS),
        "raw_message": f"External IP scanned ports 1-65535 against {random.choice(ASSETS)} and 3 other "
                        f"hosts within a 2-minute window.",
        "country": random.choice(COUNTRIES_UNUSUAL),
        "ground_truth": "true_positive",
        "ground_truth_reason": "External, unrecognized source, full port range scan against multiple hosts in a short window. Reconnaissance activity.",
    }


GENERATORS = [
    alert_failed_logins_benign,
    alert_failed_logins_malicious,
    alert_iam_privilege_change_benign,
    alert_iam_privilege_change_malicious,
    alert_data_exfil_benign,
    alert_data_exfil_malicious,
    alert_port_scan_benign,
    alert_port_scan_malicious,
]


def generate_dataset(n_per_type=4, output_path="data/alerts.jsonl"):
    alerts = []
    alert_id = 1
    for gen in GENERATORS:
        for _ in range(n_per_type):
            a = gen()
            a["alert_id"] = f"ALT-{alert_id:04d}"
            alert_id += 1
            alerts.append(a)
    random.shuffle(alerts)

    with open(output_path, "w") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")

    tp = sum(1 for a in alerts if a["ground_truth"] == "true_positive")
    fp = sum(1 for a in alerts if a["ground_truth"] == "false_positive")
    print(f"Generated {len(alerts)} alerts -> {output_path}")
    print(f"  True positives (real threats):  {tp}")
    print(f"  False positives (benign/noise): {fp}")


if __name__ == "__main__":
    generate_dataset()
