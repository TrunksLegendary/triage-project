# Runbook: Large Outbound Data Transfer

## Trigger
Network/cloud monitoring detects an outbound data transfer exceeding the
baseline volume threshold for a given account or asset.

## Initial Triage Questions
1. Is the source a known service/automation account or a human user session?
2. Does the destination match a documented, expected destination (backup
   bucket, partner integration, CDN)?
3. Did this occur inside a scheduled job window (e.g., nightly backup)?
4. What data store did the transfer originate from (general file storage vs.
   a primary production database with sensitive data)?

## Likely Benign Patterns
- Known backup/ETL service account transferring to a documented destination
  during its scheduled window.
- Volume and timing consistent with historical baseline for that job.

## Likely Malicious Patterns
- Human user session (not a service account) directly accessing a primary
  database and transferring data externally.
- Destination IP/domain not previously seen or not on an approved list.
- Off-hours timing with no corresponding scheduled job.
- Short transfer window with unusually high volume relative to the account's
  normal behavior (a "smash and grab" pattern).

## Escalation Steps
1. Direct human access to a primary data store followed by external transfer
   to an unrecognized destination is a high-priority finding by default.
2. Identify exactly what data was accessed/transferred (table names, file
   paths, record counts if available).
3. Check whether the account's credentials show any other signs of compromise
   (recent failed logins, unusual location, new MFA device registration).
4. If malicious or unclear, suspend the account's active sessions and
   credentials pending investigation, and block the destination IP/domain at
   the network egress layer.
5. Open an incident ticket with data classification of what was potentially
   exposed; loop in Privacy/Legal if the data includes PII or other
   sensitive categories.

## False Positive Closure
If determined benign, document the service account, destination, and
schedule that justified the transfer, and confirm volume is within normal
historical range.
