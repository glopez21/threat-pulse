# ThreatPulse SOC Homelab

My independent SOC homelab project for practicing SIEM ingestion, alert review, and analyst-initiated escalation.

ThreatPulse is the primary platform in this project, with Wazuh providing complementary authentication detections. Augur is the Tier 2 SOC intelligence and orchestration hub in the wider lab: it aggregates telemetry from security tools and is designed to support detection, correlation, triage, and future agentic workflows. This showcase validates only the analyst-initiated handoff to Augur and the linked case—not autonomous response or a complete XDR workflow.

## Validated lab exercises

### Telemetry and detection

Across controlled authentication test runs, I verified ThreatPulse log ingestion and complementary Wazuh authentication detections. I did not validate forwarding Wazuh detections into ThreatPulse.

### Analyst-initiated escalation

In a separate test, I used a realistic, lab-generated alert modeled on common authentication patterns to verify analyst-initiated escalation from ThreatPulse to Augur, including analyst notes and a linked case.

These were separate lab exercises, not a single end-to-end integration test or a production deployment.

For the test setup, validation details, and scope, see the [lab case study](case-study.md).

## Scope and safety

This is a controlled SOC homelab for practicing production-style workflows. The exercises were not run in a live SOC or production environment and did not involve a real incident. Internal hostnames, deployment details, credentials, and operational data are intentionally excluded from this showcase.

## Status

ThreatPulse is an ongoing effort to build a full-scale SOC operations platform. This showcase highlights selected workflows validated in an isolated homelab; the broader platform remains under active development.
