<!--
SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
SPDX-License-Identifier: Apache-2.0
-->

# Chain8:Regulatory - README

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

The regulatory surface per asset and jurisdiction: approval coverage,
periodic filing, approved public disclosure, notices, complaints and records.

## 1. Summary

Chain8:Regulatory evaluates approval coverage and deadlines and constructs a
private filing from historical facts. Only an explicitly allowed set of
metrics can appear in a public copy. It treats evidence supplied by the
issuer, the node and the reserve, and never represents that a filing was
submitted or accepted.

## 2. Motivation

An address change must not rewrite prior reporting. A complete private
schedule is not itself an approved public document, and an asset identifier
is not registration evidence. The regulatory surface keeps private evidence
separate from disclosure, applies jurisdiction and rule-version scoping, and
preserves records through current use, legal holds and the retention period.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    subgraph platform["Sentin8 platform"]
        AUTH["Sentin8:Auth"]
        SHIELD["Shield"]
        BUS["Sentin8:Bus"]
        CRON["Sentin8:Cron<br/>review and notice clocks"]
        STORAGE["Sentin8:Storage<br/>filing artifacts"]
        SYS["Sentin8:Sys"]
        STAT["Sentin8:Stat"]
        CAPT["Sentin8:Captain"]
    end
    subgraph chain8["Chain8 vertical"]
        REG["Chain8:Regulatory"]
        NODE["Chain8:Node<br/>movements and residency"]
        RES["Chain8:Reserve<br/>valued closes"]
    end
    subgraph external["Trust boundary"]
        AUTHORITY["Competent authority"]
        REVIEWER["Approved reviewer<br/>legal and disclosure template"]
    end
    PG[("chain8 database<br/>schema regulatory")]
    OPERATOR["Compliance operator"] -->|"BFF /proxy/chain8/*"| REG
    REG -->|"verify token or cert"| AUTH
    REG -->|"step-5 policy"| SHIELD
    REG <-->|"FORCE RLS / regulatory schema"| PG
    REG -->|"outbox / POST /v1/produce"| BUS
    REG -->|"POST /v1/audit"| SYS
    REG -->|"telemetry"| STAT
    REG -->|"artifact store by reference"| STORAGE
    CAPT -->|"GET /v1/health, scale, drain"| REG
    CRON -->|"M2M / schedule run"| REG
    REG -->|"public owner API"| NODE
    NODE -->|"movements and residency"| REG
    REG -->|"public owner API"| RES
    RES -->|"valued closes"| REG
    REVIEWER -->|"approved approvals and template"| REG
    REG -->|"approved filing and notice record"| AUTHORITY
```

The service runs as the `chain8-regulatory` binary on the Sentin8 shell. It
exposes health, filing, incident, change, complaint and policy routes over the
`regulatory` schema, with the approval, filing, projection, clock and retention
core behind them. [DESIGN.md](DESIGN.md) documents the schema, routes,
registration and recovery behavior.

## 4. Key Traits and Data Structures

- `Scope` - environment, asset, jurisdiction and rule version. It binds
  approvals, filings and projections to one reviewed rule set.
- `Approval` - operator, issuer, registration, legal, custody, rail, signing,
  validator access and publication evidence classes.
- `Clock` - incident, complaint, fee notice, standard change, data change,
  location change, annual review, independent review and retention deadlines.
- `Movement` - historical issuance or redemption with residency fixed at the
  event and a stable movement identity.
- `Close` - a finalized, valued day close with height, root, evidence, supply,
  par and reserve.
- `Filing` - the private schedule, including accountant evidence and breach
  count; `PublicCopy` - the separate approved captions and values only.
- `Field` - the complete selectable public metric set: issued, redeemed and
  breaches.
- `service-registration.json` and `--print-registration` - enrollment metadata
  for scopes, roles, SQL, schedules, M2M grants, policy sets and admin UI.

## 5. Rationale, Trade-offs, and Alternatives

- **Separate public projection over publishing the private schedule.** Only an
  explicitly approved field set with approved captions in the languages the
  jurisdiction requires can be released. The cost is a second reviewed document; the benefit is that new
  private evidence cannot leak by default.
- **Event-time residency over present holder address.** Historical reporting
  must not change when a holder moves. The cost is storing residency with each
  movement; the benefit is reproducible jurisdictional totals.
- **Complete periods over partial filing.** Missing days block a schedule;
  breaches are reportable, not hidden. The cost is waiting for evidence; the
  benefit is a filing that accounts for every calendar day.
- **Data-driven clocks over embedded legal conclusions.** The rule profile
  computes dates from explicit anchors, and the runtime registry supplies
  jurisdiction and template configuration. The registry is provisioned through
  the operator surface - the registry page and the deployment regulatory profile
  (`POST /v1/admin/registry/seed`). The cost is operator configuration; the
  benefit is no hardcoded jurisdiction in code.
- **Rejected:** publishing a private schedule by default, inferring
  registration from an asset identifier, counting a duplicate movement twice,
  dropping a breach from the schedule, and automatically expiring records
  under a legal hold.

## 6. Internal Implementation & Invariants

- Every required approval class must carry the exact scope, a nonzero reference
  and an expiry day on or after the assessment day.
- The inclusive date range determines the exact number of distinct close keys;
  every key must lie in range and every height must increase from a positive
  first height.
- A close requires nonzero root, evidence and par. A breach is a day with
  reserve below checked supply times par.
- Movement identity, residency and units must be positive. Identical
  duplicates count once; conflicting duplicates disqualify the schedule.
- Only event-time residency matching the jurisdiction contributes to totals.
- Captions must be present and nonblank in both languages, and the approved
  key set must match the template exactly.
- Retention never expires while evidence is current or a hold applies.
- No unsafe blocks are present.

Build and test through the group wrappers: `make build`, `make test`,
`make test-regulatory`. The tests prove the decision rules against controlled
periods and evidence; they do not prove regulator acceptance or live evidence
provenance.

## 7. Unresolved Questions / Future Designs

- Which approved rule profile and disclosure template apply to each
  jurisdiction, and who authenticates the translations?
- What evidence proves a filing was submitted and acknowledged, rather than
  only constructed?
- How will approvals, obligations, cases, retention holds and filing artifacts
  persist and recover across restarts?
- Which service entry point and registration printer expose this core as the
  enrolled `chain8-regulatory` binary?