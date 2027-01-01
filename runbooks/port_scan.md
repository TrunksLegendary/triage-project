# Runbook: Port Scan Detected

## Trigger

IDS/network monitoring detects a source scanning multiple ports and/or
multiple hosts within a short time window.

## Initial Triage Questions

1. Is the source IP a known, documented internal scanner (vuln management,
   asset discovery) or an unrecognized/external source?
2. Does the timing match a scheduled scan window?
3. How broad is the scan (single host/port vs. many hosts/full port range)?
4. Are the targeted assets expected scan targets, or sensitive/unexpected
   systems (e.g., production databases, admin interfaces)?

## Likely Benign Patterns

- Source IP is the documented internal vulnerability scanner.
- Occurs during the scheduled weekly/monthly scan window.
- Targets match the expected asset scope for that scan job.

## Likely Malicious Patterns

- External or unrecognized source IP.
- Full or unusually broad port range (e.g., 1-65535) scanned in a short
  window.
- Multiple hosts targeted in sequence, especially outside any scheduled
  scan job.
- Scan immediately followed by connection attempts on specific open ports
  (reconnaissance escalating toward exploitation).

## Escalation Steps

1. External-source, broad-range scans against multiple hosts are a
   high-priority finding by default, treat as active reconnaissance.
2. Identify which ports responded as open and whether any expose sensitive
   services (databases, admin panels, remote access).
3. Check for any follow-on connection attempts or exploitation activity
   from the same source IP in the following minutes/hours.
4. If malicious, block the source IP at the network egress/perimeter and
   open an incident ticket noting the scanned hosts and ports.
5. Notify the owners of any exposed sensitive services so they can verify
   no follow-on compromise occurred.

## False Positive Closure

If determined benign, document the scanner identity, scheduled window, and
confirm the scanned targets matched the expected scope for that job.
