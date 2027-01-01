# Runbook: Repeated Failed Authentication

## Trigger
SIEM rule fires on 5+ failed authentication attempts against a single account
within a 10-minute window.

## Initial Triage Questions
1. Is the source IP internal (corporate VPN/office range) or external?
2. Did the failed attempts end in a successful login, or remain failed?
3. Is the timing consistent with the user's normal working hours and timezone?
4. Is the source geolocation consistent with the user's known location history?

## Likely Benign Patterns
- Internal IP + business hours + eventual success = user mistyped password.
  Downgrade to informational, no action needed beyond logging.
- Known automation/service account performing expected retries during a
  documented maintenance window.

## Likely Malicious Patterns
- External IP, especially from a geolocation with no business justification.
- High attempt count (10+) in a short window with no eventual success.
- Off-hours timing inconsistent with the account owner's normal pattern.
- Multiple different accounts targeted from the same source IP in sequence
  (credential stuffing rather than a single brute-force target).

## Escalation Steps
1. If 2+ malicious indicators are present, escalate to high priority.
2. Check whether the targeted account has any sensitive privileges (admin,
   finance, infrastructure access). If so, escalate regardless of other
   indicators.
3. Cross-reference the source IP against recent threat intel feeds and any
   other alerts in the same time window (the same IP hitting multiple
   accounts is a strong signal).
4. If escalated: disable the account's active sessions, force a password
   reset, and notify the account owner and their manager.
5. Open an incident ticket with the source IP, account, and timeline; tag
   for IR follow-up if the account had elevated privileges.

## False Positive Closure
If determined benign, close with a one-line note explaining which of the
"likely benign" indicators applied (e.g., "internal IP, business hours,
eventual success - user error").
