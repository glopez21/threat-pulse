# Lab Case Study: Authentication Alert and Analyst Escalation

## Objective

Practice reviewing controlled authentication activity, validating telemetry and detection behavior, and documenting an analyst-led escalation.

## Lab setup

The exercise used an isolated canary lab and controlled authentication scenarios modeled on common real-world activity. The escalation test used a realistic, lab-generated alert. This public write-up omits raw events, alert payloads, hostnames, and addresses.

## Validation

### Telemetry and detection

Across controlled lab runs, I verified that:

- ThreatPulse ingested the relevant security logs.
- Wazuh produced complementary authentication detections.

These checks confirm the observed ingestion and detection behavior in the lab; they do not establish that Wazuh detections were forwarded into ThreatPulse.

### Escalation

In a separate test, I initiated escalation from ThreatPulse to Augur using a realistic, lab-generated alert modeled on common authentication patterns. The resulting case included analyst notes and a linked case record.

## Outcome

These exercises gave me practice with SIEM log review, alert context, incident documentation, and a manual Tier 1-to-Tier 2 handoff.

## Boundaries

- The telemetry/detection checks and the escalation check were separate test runs.
- The alert was generated for the lab; this was not a response to a real incident.
- Results are specific to this lab and are not evidence of production deployment or operational service levels.
