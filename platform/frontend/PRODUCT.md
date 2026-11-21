# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
- SOC analysts triaging alerts, cases and automated responses (Analyst role).
- Administrators who govern detection, response policy, users, audit and service health (Administrator role).
- CSCI321 capstone graders and demo viewers who see the console in a short walkthrough.

## Product Purpose
AthenaSec is a security operations console: Wazuh alerts are assessed by an AI agent, which proposes or runs responses (block, isolate) under a policy, with an analyst in control of every decision that matters. Success: an analyst knows within seconds what is still moving, what is handled, and what needs their decision.

## Positioning
Human-in-the-loop automated response: the agent acts inside an explicit whitelist and safeguards, and every admin change is audited with old and new values.

## Operating Context
Front-end prototype (React 19, Vite, react-router v7). Data is mocked in `src/data/` or read from the backend adapters in `src/api/`. Two roles with separate page sets. `npm run verify:ui` is the UI regression gate.

## Capabilities and Constraints
- Two presentation modes with a toggle: **Technical** (dense, identifiers, routes, mono data) and **Visual** (imagery first, plain language, fewer identifiers). Same data, same actions, same routes in both.
- The kill switch stays visibly unavailable until a secure backend endpoint exists.
- Fonts are self-hosted; no external font CSS.

## Brand Commitments
- Name: AthenaSec, after Athena: wisdom, strategy and protection (owl, aegis, Parthenon).
- Logo: `public/athenasec-logo.png` (silver mark), shown through `BrandMark`.

## Evidence on Hand
Sample alerts, attack paths, cases, executions, services and audit records in `src/data/`. No real customers, metrics or testimonials exist; none may be invented.

## Product Principles
1. The analyst decides; the interface shows what is still moving first.
2. Same truth in both modes: Visual simplifies wording and imagery, never the facts.
3. Severity colour is reserved for meaning.
