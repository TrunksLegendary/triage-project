# Runbook: IAM Policy / Privilege Modification

## Trigger

Cloud audit log (CloudTrail/equivalent) shows an IAM policy attached,
modified, or escalated outside of automated infrastructure-as-code pipelines.

## Initial Triage Questions

1. Was this change made by a known CI/CD service account, or by a human
   identity?
2. Is there an associated, approved change ticket or deployment record?
3. Did the change happen inside a documented maintenance/deploy window?
4. What is the scope of the new permission (read-only vs. administrative)?
5. Is the source IP/session consistent with where this identity normally
   operates from?

## Likely Benign Patterns

- Known CI/CD service account (e.g., svc-ci-runner, terraform-apply-bot)
  attaching a scoped, least-privilege policy as part of a tracked deployment.
- Change matches an open, approved change ticket.
- Occurs inside the documented deployment window from the expected source.

## Likely Malicious Patterns

- A human identity granting themselves elevated privileges
  (self-privilege-escalation), especially AdministratorAccess or equivalent.
- No associated change ticket.
- Off-hours timing with no deployment activity in progress.
- Source IP/session inconsistent with the identity's normal access pattern.
- Privilege granted to a newly created or rarely-used identity.

## Escalation Steps

1. Self-privilege-escalation by a human identity with no change record is a
   critical-priority finding by default; escalate immediately.
2. Identify the full blast radius: what can this identity now access that it
   couldn't before?
3. Check CloudTrail for any actions taken using the new privileges in the
   minutes/hours following the grant.
4. If malicious, revoke the added policy, suspend the identity's active
   sessions and keys, and require manager/security sign-off before
   restoration.
5. Open an incident ticket with full IAM diff (before/after policy state),
   timeline, and any actions taken with the elevated access.

## False Positive Closure

If determined benign, document which service account and change ticket
justified the action, and confirm the policy scope matches what was
requested in the ticket.
