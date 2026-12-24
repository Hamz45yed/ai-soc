# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Delegated: React + Vite + TypeScript on the front end; Fastify + SQLite on the back end; an OpenAI-compatible AI provider with a deterministic local fallback; Wazuh Manager and Indexer APIs behind a demo/live adapter. Chosen so the product runs end to end with one command and can be pointed at a real Wazuh deployment through environment variables.

## Users

*(Inferred from the brief; no interview was run.)* Tier-one and tier-two SOC analysts working a queue of Wazuh alerts during an eight- to twelve-hour shift, often on a wide monitor in a dim operations room. They need to decide quickly which alerts are real, what happened, and what to do next.

## Product Purpose

*(Inferred.)* An AI SOC analyst that sits on top of Wazuh: it ingests alerts, triages them, correlates related signals into investigations, explains its reasoning with evidence, and proposes response actions that a human approves. Success means an analyst can move from an alert to a defensible decision in minutes, not hours.

## Positioning

*(Inferred.)* Every AI verdict is shown as a working hypothesis tied to the underlying Wazuh evidence and a recommended action, never as an opaque score. The analyst stays in command: the AI drafts, the human approves anything that changes a host or account.

## Operating Context

*(Inferred.)* Wazuh Manager and Indexer provide agents, rules and alerts. The SOC analyst reads dashboards, filters an alert queue, investigates individual alerts and cases, asks follow-up questions in a copilot, and checks that the Wazuh integration is healthy.

## Capabilities and Constraints

- Wazuh integration: Indexer alert sync, Manager agents and status, optional active response. A clearly labeled synthetic demo dataset is used when no live Wazuh credentials are configured.
- AI engine: pluggable OpenAI-compatible provider; deterministic local triage engine when no model key is present.
- Human-in-the-loop response actions: approve or reject proposed actions; all actions are logged.
- No fabricated certifications, customer names, or performance benchmarks.
- Not affiliated with Wazuh, Inc.

## Evidence on Hand

No real Wazuh telemetry, customer data, or brand assets were supplied. All alert, agent, and case content in the demo is synthetic and labeled as such.

## Product Principles

1. Triage first: the next decision is always the most prominent thing on the screen.
2. Show the evidence behind every AI claim.
3. Human approval before consequential response actions.
4. Calm under alert fatigue: severity is legible, not theatrical.

## Accessibility & Inclusion

Standard WCAG AA contrast for text and controls, full keyboard operation for navigation, filters, drawers, and approvals, and respectful reduced-motion behavior.
