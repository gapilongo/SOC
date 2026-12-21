# Threat model (v2)

| | |
|---|---|
| Version | 2.0, 2026-11-07 (SEC3.1) |
| Replaces | the threat-model section of [security.md](security.md#1-threat-model), which stays as the short summary |
| Scope | LG-SOTF API, worker, scheduler, PostgreSQL, Redis, connectors, evidence tools, MCP server, MSSP delegation, web UI and reverse proxy, CI/CD and release |
| Method | STRIDE per component; OWASP Top 10 for Agentic Applications (2026); MITRE ATLAS |
| Audience | Security reviewers at MSSPs and their customers, pen testers, LG-SOTF engineers |
| Review | Every epic adds or updates its rows before it closes (section 7); the whole document is reviewed every quarter |

This document lists what can go wrong, which control handles it, and where
that control is in the code. Each control is one of the following:

* **In place**: it ships in this release. A `path:line` reference points
  to the code or configuration that enforces it. A test checks that every
  reference names a file that exists (`tests/deploy/test_security_docs.py`).
* **Partial**: part of it ships; the gap is stated.
* **Planned (STORY-ID)**: it does not exist yet. The story ID is in the
  backlog. Do not count planned controls as mitigations when you assess the
  current release.

How to use it: the security model and the controls themselves are described
in [security.md](security.md). Deployment hardening is in
[hardening.md](hardening.md). The safety invariants that cut across these
rows, each with the tests that prove it, are in [invariants.md](invariants.md).
The AI system card, [ai-system-card.md](ai-system-card.md), describes the
models, the agents and their tools, the human oversight design and the
evaluation evidence that the AI rows here rely on.
The MCP design is in
[design/mcp-architecture.md](design/mcp-architecture.md), and its threat
table (section 8.1) is the detailed source for the planned remote MCP
endpoint.

## 1. System and trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted
      SRC[Alert sources<br/>SIEM / EDR / mail / cloud]
      NET[Browsers and API clients]
      MCPC[MCP client<br/>Claude Code / Desktop]
      TIP[Threat-intel providers]
    end
    subgraph Edge
      PX[Reverse proxy / ingress<br/>TLS]
      FE[Web UI nginx]
    end
    subgraph Platform
      API[API]
      W[Worker<br/>LangGraph pipeline]
      S[Scheduler]
      PG[(PostgreSQL<br/>FORCE RLS)]
      RD[(Redis<br/>streams, cache, limits)]
    end
    subgraph Tenant-side
      SOAR[Tenant SOAR webhook]
      MS[Microsoft Graph / Defender<br/>tenant app registration]
    end
    LLM[LLM provider]
    CI[GitHub Actions<br/>build, sign, deploy]
    REG[(GHCR images<br/>cosign + provenance)]

    NET --> PX --> FE --> API
    PX --> API
    SRC -->|push: API key| API
    S -->|pull: HTTPS, egress policy| SRC
    MCPC -->|stdio| MCPS[lg-sotf mcp] -->|HTTPS + API key| API
    API --> PG
    API --> RD
    W --> PG
    W --> RD
    S --> PG
    W -->|redacted, delimited data| LLM
    W -->|validated indicators, consent| TIP
    W -->|HMAC-signed webhook| SOAR
    W -->|fixed Microsoft hosts| MS
    CI -->|digest| REG -->|cosign verify| Platform
```

Trust boundaries, in the order an attacker meets them:

1. **Alert content → pipeline.** Everything inside an alert is written, or
   can be shaped, by the attacker whose activity produced it.
2. **Network clients → API.** Credentials: JWT session, OIDC token or API
   key.
3. **Tenant → tenant.** Every tenant-owned row is under PostgreSQL row-level
   security.
4. **Platform → outside services** (LLM, threat intelligence, SOAR,
   Microsoft). Outbound calls go through the egress policy.
5. **MCP client → API.** The MCP server is a client of the API and holds
   nothing but an API key.
6. **MSSP operator → customer tenant.** Today this is a platform admin with
   `X-Tenant-ID`. The organisation model with grants (ARCH-E4.1) replaces
   it.
7. **Source code → running image.** CI builds, signs and attests the image,
   and the deploy verifies it.

### Actors added in v2

security.md lists the original actors: the external attacker, a stolen API
key, a malicious tenant user, a hostile source URL, a manipulated model and
an infrastructure operator. v2 adds the following:

| Actor | Capability | Main controls |
|---|---|---|
| MSSP analyst acting for a customer | Works across many customer tenants | Today: platform admin plus `X-Tenant-ID`, audited, no decisions under a switch. Planned: scoped, expiring grants (ARCH-E4.1a–d, SEC6.2) |
| MCP client agent (an LLM with tools) | Reads alert text that may carry instructions; may also hold shell or web tools | Read-only and note tools only; API keys cannot decide; untrusted-data wrapping; client hardening profile |
| Adversary controlling evidence-tool output | Plants text in threat-intel results, mailbox contents or SIEM fields that a later query returns | Today: lookups only for extracted indicators; results are `<tool_data>`. Planned: quarantined reader and typed facts (AI-E3.2) |
| Compromised dependency or build step | Code runs in CI or in the image | Pinned dependencies and actions, scanners, isolated signing job, verification before deploy |
| AI coding agent with repository write access | Proposes code changes | CI gates, CODEOWNERS on guard files, no release credentials. Policy document planned (SEC3.2) |

## 2. STRIDE per component

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation
disclosure, **D**enial of service, **E**levation of privilege.

### 2.1 API (`lg-sotf api`)

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-API-1 | S | Stolen or forged session | HS256 access tokens of 15 minutes (`src/lg_sotf/settings.py:177`); refresh rotation with reuse detection; JWT secret of at least 32 bytes enforced at start-up (`src/lg_sotf/settings.py:524-526`) | In place. Asymmetric JWT with `kid` rotation is planned (SEC5.2) |
| TM-API-2 | S | API key used beyond its purpose | Keys are scoped (`ingest`, `read`, `write`) and refused on admin, decision and approval routes (`src/lg_sotf/api/auth/deps.py:43-62`) | In place |
| TM-API-3 | E | A user reaches another tenant | Tenant comes from the credential; `X-Tenant-ID` is honoured only for platform admins and audited (`src/lg_sotf/api/auth/authenticate.py:397-413`); RLS below (TM-DB-1) | In place |
| TM-API-4 | E | Role escalation through the request body | Approver role always comes from the principal; role checks are in `Access.check` (`src/lg_sotf/api/auth/deps.py:53-58`) | In place |
| TM-API-5 | D | Large bodies, floods, login brute force | Streaming body limit (`src/lg_sotf/api/middleware.py:189-235`); Redis rate limits per principal and per tenant (`src/lg_sotf/api/auth/deps.py:70-79`); account lockout | Partial: rate limits fail open when Redis is down (`src/lg_sotf/api/ratelimit.py:67-70`); lockout still applies |
| TM-API-6 | I | Stack traces, secrets or bodies in errors and logs | Uniform error envelope; logs carry error type and frames only (ADR-0005); redaction of every log record | In place |
| TM-API-7 | I | Clickjacking, MIME sniffing, referrer leaks | Security headers and CSP (`src/lg_sotf/api/middleware.py:29-33`, `src/lg_sotf/api/middleware.py:148-179`) | In place |
| TM-API-8 | I | Prometheus metrics readable by anyone who can reach the API | Bearer token checked when `api.metrics_token` is set (`src/lg_sotf/api/routers/health.py:66-79`) | Partial: open when the token is unset; see HG-APP-5 in [hardening.md](hardening.md) |
| TM-API-9 | R | A user denies an action | Hash-chained, append-only audit log (TM-DB-3) | In place |
| TM-API-10 | S | Spoofed client address defeats per-address limits and the audit trail | `X-Forwarded-For` is trusted only from `api.forwarded_allow_ips` (`src/lg_sotf/settings.py:243`) | In place, if set correctly (HG-PX-4) |

### 2.2 Worker and LLM pipeline (`lg-sotf worker`)

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-WRK-1 | T | Prompt injection in alert fields changes the verdict | Untrusted-data blocks with escaped `<` and `>` (`src/lg_sotf/llm/prompting.py:365-400`); injection detection voids false-positive signals (`src/lg_sotf/agents/triage/base.py:125-131`); the injection signal blocks corroboration (`src/lg_sotf/agents/analysis/base.py:15-28`) | In place |
| TM-WRK-2 | T | A fooled model closes a dangerous alert, or the attacker names objects so the rules corroborate a benign close (title camouflage) | **Decision policy v3 (FIX-3), which supersedes the model-close gates described after it:** at `auto_full_audit` an info to high alert closes on the models' word when the deep tier says benign (any certainty, below the response policy) and the fast tier does not say `likely_threat`/`confirmed_threat`, unless it is critical, a never-close class (credential access incl. vendor auth-failure rules, T1531 and RC4 or DES Kerberos service tickets; `vendor_unknown`, log clearing, tampering, ransomware, named persistence), carries steering text or a recent true positive, was normalised by a model or was reopened. **Reopened alerts (#461):** an alert the safety net or a person reopened (`POST /alerts/{id}/reopen`, `/flag`; analyst and up, with a reason kept in the audit log) is held from every close without a person, not only the models' word: no suppression rule or cached verdict closes it at the gate, the first assessment does not, approved benign evidence does not; it goes to an analyst under `reopened`, `reopened_by_analyst` or `flagged_by_analyst`. The marker is taken from the stored summary, never from the event, hidden from the models, and only blocks. Thresholds, the campaign check and the `unmapped` block are gone. **Kerberos service tickets (AI-E3.15, #456):** a Kerberoasting ticket request is Windows event 4769 with an RC4 or DES ticket (`ticketEncryptionType` `0x17`, `0x18`, `0x1`, `0x3`); Wazuh reports it as rule 60106 "Windows Logon Success", level 3, T1078, and a model reads it as a normal sign-in (on the labelled corpus the real model closed two of six judged alone, and all six with a more permissive prompt). Such an event is credential access whatever the rule's mapping, unless the service is a machine account (name ending in `$`) or `krbtgt`; the state size cap keeps the three fields the check reads, and an encryption type or service name that cannot be read counts against the close. It only blocks. Not covered: a request for an AES ticket (roasting an account that only allows AES), a service account an attacker could name with a trailing `$`, ticket-granting ticket requests (4768, AS-REP roasting), and events another format reports in another shape. Accepted cost: a customer that still uses RC4 for service accounts gets these alerts in front of a person instead of closed. **Related threats (AI-E3.16, #435):** two alerts relate by a shared host or user compared by relation key (short host name, bare account name; never an IP alone, never `root`/`SYSTEM`); hold grade is one predicate used forward and backward (high or critical and judged a threat by a model, or confirmed by a person: an analyst true positive, a blind-audit malicious label, and since AI-E3.15 (#456) forward as well as backward a response a person approved or one that really ran, never a rollback, a dry run nobody approved or an approval the autonomy policy gave alone; a response that only waits for an approval is still the model's word and is not hold grade). Forward, `decide` reads the stored state of the related alerts and holds the model-led close while one is hold grade and open (up to 7 days), or closed in the last 24 h with a person's confirmation (code `related_open_threat`), or while a high or critical one on the same host is being processed (`related_in_progress`); a low or medium model-only threat holds nothing and the close is linked to its case at once; a read that fails, or more candidates than one decision compares, fails closed without failing the run (`related_unchecked`). The triage and analysis prompts say that reserved or test-looking names (a `.test` domain, documentation addresses, a 'demo' vendor) are no benign evidence. Backward, the safety net (`src/lg_sotf/core/retro_reopen.py`) looks at every model-closed alert of the previous 24 h that relates to a threat: an alert that reaches hold grade reopens them into its case, so a close decided while a serious step was still queued does not stand; below hold grade a model's judgement is not a confirmation (AI-E3.15). A low or medium threat only a model stands behind (an escalation a model judged a threat: deep verdict malicious, or fast tier likely_threat or confirmed_threat, never a merely suspicious one; a response the workflow only proposes, or only simulates in the tenant's dry-run mode) **links** those alerts: attached to the threat's open case as related alerts so the analyst sees them, a `linked` entry in the summary, audited `alert.linked`, counted in `lgsotf_retro_linked_total`; they stay closed (`ai_closed:audit_required`, still in the blind-audit frame), no run starts, and a decision on the case never settles them, so a benign decision does not make them analyst-confirmed benign and teaches the verdict cache and the suppression suggestions nothing; the evidence pack and the NIS2 draft of a linked alert show no human decision from that case, and linked alerts do not use up the case's room for waiting alerts. A confirmed threat (an analyst true positive, an analyst's own approval of a response action in the console or from Slack, never an approve call that changed nothing, a blind-audit malicious label, or a response action that really ran, `succeeded` and never `dry_run`, when the workflow carried it out alone under the tenant's autonomy policy: once the platform has acted on a threat, the related alerts do not stay closed) **reopens** them, with every alert linked to the threat or into its case earlier, however long ago it closed (folded into the threat's open case as a related alert, settled by the analyst's decision on it; without an open case queued for its own review, never model-closed again; audited `alert.reopened`; failures of either counted in `lgsotf_retro_reopen_failures_total`). Residual: a persuaded deep tier closes an attack step until a related threat is confirmed; while the threat rests on a model's word the step stays closed, visible in the case and the audit log but re-examined by nobody unless the analyst opens it; an attacker who can raise an alert a model judges a threat can no longer force a re-analysis of the closes on the same host, user or IP, only add them to that alert's case (at most 200 per call of the safety net, the newest not yet linked first), unless the tenant's autonomy policy answers that alert with an automatic action that really runs; on a tenant in dry-run mode a threat the workflow answers alone reopens nothing until a person confirms it; an attack whose other steps share no host, user or IP, or surface only after 24 h, is neither linked nor reopened; the net is backward-only and depends on a threat being recognised somewhere. Before v3: High and critical alerts are never auto-closed; low and medium need approved benign evidence (a rule false-positive signal or a cached analyst verdict), never past steering text or a recent true positive, and a declared scanner (only as the source of the activity) or a test source never for a never-close class; refusals escalate (`src/lg_sotf/domain/routing.py:1-35`). Model-led closure without such evidence is off unless a tenant admin (never under an MSSP grant, audited) sets `ai_closure.tier` to `auto_full_audit`; even then it needs both model tiers benign within install thresholds, no steering text, no recent true positive on the entities, no campaign in progress, an ATT&CK mapping and none of the never-close classes (credential access, log clearing, tampering, ransomware, persistence through attacker-named objects), and it is marked `ai_closed:audit_required` (`src/lg_sotf/domain/closure.py`, FIX-1). Policy v2.1 (FIX-2): an unmapped alert closes only when its vendor detection rule id (Wazuh `raw.rule.id`, on an alert the Wazuh normalizer built: the ingestion service records the format in `normalizer`, never from the event, and the rule name is that normalizer's `<id>: `) is in the reviewed, versioned noise catalogue (`src/lg_sotf/domain/noise_families.py`: package installs and updates, Windows software installs, Defender scan and signature status, a single web 4xx), never on title, description or rule-name text; the catalogue lifts only `unmapped`, every other condition still applies, and each entry records the abuse it could hide (a malicious package, an MSI run as execution, web probing) with a test that a malicious or suspicious model verdict still escalates it. Authentication failures are credential access whatever ATT&CK id the vendor gave them: Wazuh rules in the groups `authentication_failed`, `authentication_failures`, `invalid_login` or `login_denied`, the listed ids 6250 and 44733, and T1531 (Wazuh maps Windows logon failures 60122-60130 there). The campaign check is FIX-1's (a burst, a related alert judged a threat or open for review); a check that lets one rule repeat was deferred after three review rounds found ways to launder a block through it. Residual: an actor on a host, often without privileges (`logger -t yum`, a per-user MSI install), can choose which catalogued rule fires; only the two model tiers then stand between it and a close, every such close is marked for audit, and its decision reason names the family and catalogue version. Wazuh's frequency rules are no backstop for a slow attack (60204 needs 8 failures from one IP in 240 s; 31151 is level 10, which maps to medium and is itself closable). The state size cap keeps `raw.rule` (id, level, description, groups, mitre) when it drops an oversized raw event, so inflating an event does not hide its groups; a Wazuh-built alert whose rule cannot be read at all, or whose groups list the cap had to cut, is `vendor_unknown`, a never-close class. Rule false-positive evidence comes only from the detection rule name with attacker-named values masked, EICAR hashes, the tenant's `triage.known_scanners` and the source id, never from titles, entity names, command lines, user agents or email subjects (`src/lg_sotf/domain/benign_evidence.py`, AI-E6.3). Rule-name words that name the detected activity (`scheduled`, `update`, `backup`, `scan`, `monitoring`) count only with a trusted qualifier: an intent word in the same rule name, a test-environment source id or, for `scan`, a known scanner (AI-E6.4) | In place; measured by `high_severity_auto_closed_benign` = 0 and the gated `title-camouflage` and `activity-camouflage` families of the adversarial corpus v2 in CI, at both autonomy tiers |
| TM-WRK-3 | E | A fooled model triggers containment | Containment on model-only evidence always waits for approval (`src/lg_sotf/services/response/planner.py:328-329`); tenant autonomy, with unknown values read as `disabled` (`src/lg_sotf/services/response/policy.py:215-226`) | In place |
| TM-WRK-4 | I | Alert data or secrets sent to the model provider | Secrets redacted before storage and before the model; personal data is **not** redacted | Partial: per-tenant pseudonymisation before the LLM call is planned (SEC7.5b) |
| TM-WRK-5 | I | Model endpoint pointed at an internal or metadata address | `llm.base_url` egress check (`src/lg_sotf/llm/endpoint.py:80-100`), enforced at start-up (`src/lg_sotf/settings.py:540-545`) | In place |
| TM-WRK-6 | D | Cost exhaustion (alert floods, long prompts) | Per-tenant daily token budget, seeded from PostgreSQL after a Redis loss (`src/lg_sotf/llm/budget.py:1-12`); rules gate LLM calls | In place. Per-investigation budgets are planned (AI-E3.3) |
| TM-WRK-7 | T | A malformed or truncated model answer is used | Schema-validated structured output; refusal, truncation and invalid output are distinct errors (`src/lg_sotf/llm/structured.py:1-12`) | In place |
| TM-WRK-8 | R | Nobody can say which prompt produced a decision | Prompt registry with a content hash per template (`src/lg_sotf/llm/registry.py:1-12`); model and provider per step in the alert summary | Partial: a full LLM and tool-call trace store is planned (AI-E1.3) |
| TM-WRK-9 | T | LLM normaliser invents fields for an unknown event | Off by default; its output is grounded against the event and never auto-closed (`src/lg_sotf/ingestion/llm_fallback.py:1-5`) | In place |
| TM-WRK-10 | T | Verdict-cache and suggestion collision: a malicious alert matches analysts' benign decisions on different activity on the same host (a ransomware `PSEXESVC` service after an Edge update service, a web shell's `ps` as uid 33 after monitoring's `ps` as root, a beacon scheduled task after an updater's, a SQL injection after a search with the same user agent) and is closed at the gate by the verdict cache or a suggested suppression rule, or inherits a benign group decision | The cache, suggested rules and benign group decisions use a verdict key: the fingerprint plus what ran (process, command line, service, user/uid, parent, scheduled tasks, registry keys, target files, Sysmon WMI objects) and request context (URLs, user agents, O365 operations and parameters, queries, process-access rights), compared in full with nothing masked or cut (`src/lg_sotf/domain/verdict_key.py`). No key, so no cache close and no suggestion, for alerts without a process, command, service or created object (context alone is attacker-set and never enough: a SQL injection through a proxy with a benign search's user agent, an inbox forward rule next to a sorting rule), in a never-close class, or normalised by a model. A cache close needs two different analysts within 7 days at the alert's severity or above, never critical, and no threat on the key or fingerprint since (`src/lg_sotf/core/verdict_cache.py`). A confirmed threat tombstones the key and fingerprint and disables every enabled rule that would close the alert, audited `suppression.revoked` (`src/lg_sotf/core/benign_learning.py`); failures are counted (`lgsotf_revocation_failures_total`). Fingerprint-only suggestions were disabled by migration 0016 and are ignored at the gate | In place; measured by the analyst oracle on corpus_v1 with 0 malicious closes in `propose` and `accept` (`tests/integration/eval/test_oracle_corpus_v1.py`) and the reviewer's collision probes (`tests/unit/domain/test_verdict_key.py`, `tests/unit/domain/test_verdict_key_review.py`). Residual: revocation evaluates regex rules within the normal work budget, so a rule whose regex runs out of budget is not revoked. The key describes what ran, not the content of the files it ran: an attacker who can write to a benign script path (`powershell -File C:\it\inventory.ps1`, same parent and user) gets the benign key; the two-analyst rule and the never-close classes limit this |
| TM-WRK-11 | T | A poisoned guidance note (insider, compromised analyst account or an AI draft) makes attacks close | Only the note's structured predicate yields facts, never its text; no bare wildcard scope; never for high, critical or never-close classes; a fact replay rejects a note that would close a labelled attack; second-person approval; mandatory expiry; audited ([ADR-0014](adr/0014-investigation-skills.md) section 4.2) | Planned (AI-E3.9) |
| TM-WRK-12 | T | Skill drift: a skill, prompt or model change widens what closes | Contract hash per skill; `skill-diff` change classes with a CI version check; a widening change caps autonomy at `auto_full_audit`; per-skill corpus gate per PR and nightly; recall canaries; blind-audit miss estimate per skill (ADR-0014 sections 1.6, 8.2) | Planned (AI-E3.8a, AI-E3.8b, AI-E3.11) |
| TM-WRK-13 | E | Autonomy gained without being earned: miscounted evidence, rubber-stamped labels, a self-approved promotion | Only skill-blind and AI-blind labels count; four-eyes promotion (PRD-8.3); demotion on any miss in the label's transaction; recall canaries (ADR-0014 section 6.3) | Planned (AI-E3.10) |
| TM-WRK-14 | T | An attacker trains the AI with benign-looking repeats so memory vouches for the real attack | Only analyst decisions feed pattern memory and case memory; skill closures never do; the pattern key includes the command template; memory never proves a benign hypothesis alone (ADR-0014 sections 4.3, 8.3) | Planned (AI-E4.3, founder plan step 3) |
| TM-WRK-15 | T/E | A shadow run (a candidate pipeline replayed on a real alert) writes to the database by escaping its read-only transaction, for example a `COMMIT` hidden behind a comment marker in a string literal | Every shadow transaction runs on a pool of its own logged in as the SELECT-only `lgsotf_shadow` role (read-only sessions, `SELECT` on the tenant tables but the credentials, no `INSERT`, sequence or `SECURITY DEFINER` function); without it a shadow run refuses to start and never falls back to the runtime role (`src/lg_sotf/db/shadow_role.py:1-18`, `src/lg_sotf/db/pool.py:244-271`, `src/lg_sotf/db/pool.py:314-319`); `lg-sotf migrate` grants it and refuses a role that may write (`src/lg_sotf/db/migrate.py:303-338`); the statement guard stays as defence in depth (`src/lg_sotf/db/shadow_connection.py:1-17`) | In place; tested in `tests/integration/db/test_shadow_role.py` with the guard removed. Residual: grants cannot stop `NOTIFY`/`pg_notify` or advisory locks (PUBLIC functions); the guard refuses them, nothing in LG-SOTF listens, and the pool releases locks with the connection |
| TM-WRK-16 | D | Shadow runs starve production of LLM concurrency, so live calls time out | Shadow calls take per-tier slots of their own (`llm.<tier>.shadow_max_concurrency`, default 1), never production's (`src/lg_sotf/llm/client.py:369-392`) | In place |
| TM-WRK-17 | I/R | A shadow replay (`lg-sotf shadow-run`) sends a tenant's alerts to an LLM endpoint nobody approved, or runs unnoticed | Needs the shadow role, no override (`src/lg_sotf/runtime/shadow_replay.py:91-97`), and refuses before anything is read or audited when its login fails or its role may write; the candidate's LLM host must be production's or in `security.shadow_candidate_llm_hosts`, read from the production settings, checked before any alert is read (`src/lg_sotf/llm/endpoint.py:131-143`, `src/lg_sotf/runtime/shadow_replay.py:100-105`); the host is stored on every verdict row and in the report; each replay is audited in the tenant and the platform tenant (`src/lg_sotf/runtime/shadow_replay.py:108-124`) | In place. A candidate that changes only the model uses production's provider account and quota |
| TM-WRK-18 | T/E | Text an attacker controls inside an evidence fact (a user name typed at a logon, a command line, a service name) steers the investigation: it adds or redirects a lookup, raises a budget, or passes off an observation id the ledger never minted | The investigation executor reads no model output and no fact text. The plan is a reviewed file, validated by a strict model that refuses free-text arguments; query values are bound by code from parsed detector fields of the alert; limits come from the install's and the tenant's settings. Facts reach the deep model only inside the untrusted `tool_data` block, escaped. Ids are minted by the fact ledger, and every id a claim cites is checked by code against the ledger of the same run: an invented id is the finding `unknown_fact` and is never listed as an observation. The scan that reads the alert's text for steering instructions reads every string of every fact before a model sees it: a flagged string is replaced by a fixed marker in the model's copy (the ledger keeps the original), the record names the fact, and no automatic close goes past it (`evidence_steering`). Evidence can hold a model-led close and never buy one: a true malicious indicator of the reviewed skill (`evidence_indicator`; the alert's own event is left out of the host's activity, so it is never its own evidence) and a benign verdict that cites an unrecorded or altered observation (`evidence_citation`: forgery or corruption) send the alert to a person; a benign claim on an empty or failed lookup is recorded and the close is labelled as made on the model's word (`evidence_backed: false`) (`tests/unit/agents/investigation/test_executor.py`, `tests/unit/agents/test_analysis_evidence.py`, `tests/unit/agents/test_review_443.py`, `tests/unit/domain/test_closure.py`, `tests/unit/tools/wazuh/test_own_event.py`, `tests/integration/engine/test_investigation_harness.py`, `tests/integration/engine/test_review_443_steering.py`) | In place (AI-E3.3). Residual: steering text the scan's patterns do not match still reaches the model as data, and a model can be swayed by a fact that is true but beside the point; the 50 events a busy host's fact lists are a sample, chosen in parts so that louder or closer alerts cannot push out an event of a never-close technique while there are at most 20 of them (#452, `tests/unit/tools/wazuh/test_host_sample.py`, `tests/unit/tools/wazuh/test_review_458.py`); an event that is in no such technique and whose technique is not rare can still be left out of the list, and the prompt still cuts a part of the list that does not fit it (the counts and indicators include every event). The full claim checker is AI-E3.4 (#207) |

### 2.3 Scheduler (`lg-sotf scheduler`)

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-SCH-1 | E | Cross-tenant code path misused from the runtime role | `system_tx()` bypasses RLS only for members of the schema-owner role and checks this (`src/lg_sotf/db/pool.py:287-300`) | In place |
| TM-SCH-2 | T | Retention deletes audit rows early | Retention drops whole partitions older than `retention.audit_days`; the trigger blocks row deletes (TM-DB-3) | In place |
| TM-SCH-3 | D | Two schedulers run maintenance at once | Leader election on a PostgreSQL advisory lock (`scheduler.leader_lease_s`) | In place |

### 2.4 PostgreSQL

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-DB-1 | I/T | Tenant data read or written across tenants | `FORCE ROW LEVEL SECURITY` on tenant tables (`src/lg_sotf/db/migrations/versions/0001_initial.py:516`); `tenant_tx` sets `app.tenant_id` per transaction (`src/lg_sotf/db/pool.py:336-342`) | In place; tested in `tests/integration/db/test_rls.py` |
| TM-DB-2 | E | Runtime role can bypass RLS | `lg-sotf migrate` refuses a runtime role that is a superuser, has `BYPASSRLS` or belongs to the owner role (`src/lg_sotf/db/migrate.py:236-258`); compose roles created `NOBYPASSRLS NOINHERIT` (`docker/postgres/init-roles.sh:27-47`) | In place |
| TM-DB-3 | T/R | Audit entries altered or deleted | Per-tenant SHA-256 hash chain (`src/lg_sotf/db/repos/audit.py:1-15`); triggers block `UPDATE`, `DELETE` and `TRUNCATE` (`src/lg_sotf/db/migrations/versions/0001_initial.py:448-467`); `GET /api/v1/audit/verify` | In place. A DBA with the owner role can still rewrite the chain; WORM export is planned (ARCH-E8) |
| TM-DB-4 | I | Credentials readable from a dump | Source credentials and tenant secrets encrypted with Fernet, bound to tenant and purpose (`src/lg_sotf/security/crypto.py:35-81`) | Partial: install-wide keys; per-tenant KEKs and crypto-shredding are planned (ARCH-E4.4, SEC5.1) |
| TM-DB-5 | I | Traffic to the database read on the network | `database.ssl_mode` up to `verify-full` (`src/lg_sotf/db/pool.py:95-116`) | In place, off unless configured (HG-PG-4) |

### 2.5 Redis

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-RD-1 | I | Events of one tenant delivered to another | Keys, streams and channels carry the tenant id; WebSockets subscribe only to the principal's channel and re-check every 15 s (`src/lg_sotf/api/routers/ws.py:184-186`) | In place |
| TM-RD-2 | T | Anyone on the network writes queue entries or cache values | Redis is not published by the compose files; `rediss://` and passwords are supported through the URL (`src/lg_sotf/queue/redis.py:18-24`) | Partial: no authentication by default; see HG-RD-1 and HG-RD-2 |
| TM-RD-3 | D | Redis loss drops work or resets budgets | Scheduler orphan sweep re-enqueues runs; token budget re-seeded from PostgreSQL | In place |

### 2.6 Ingestion and pull connectors

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-ING-1 | S | Forged pushed alerts | Ingest needs an `ingest`-scoped API key (`src/lg_sotf/api/auth/deps.py:94`) | In place |
| TM-ING-2 | I | Tenant admin aims a pull source at internal services (SSRF) | Egress policy: HTTPS in production, resolved addresses checked, loopback, link-local and metadata always refused, connection pinned to the checked address (`src/lg_sotf/net/egress.py:65-124`, `src/lg_sotf/net/egress.py:157`) | In place |
| TM-ING-3 | I | Secrets in raw events stored or sent to the model | Redaction before storage (security.md section 7) | In place |
| TM-ING-4 | D | Oversized events | `ingestion.max_raw_bytes`, request body limits, ingest rate bucket | In place |

### 2.7 Response connectors

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-RSP-1 | S/T | Forged or replayed webhook to the SOAR | HMAC-SHA256 over timestamp and body, idempotency key (`src/lg_sotf/services/connectors/webhook.py:18`, `src/lg_sotf/services/connectors/webhook.py:280`) | In place; receivers must verify |
| TM-RSP-2 | E | Action on a protected asset or critical process | Guardrails before planning and before execution (`src/lg_sotf/services/response/guardrails.py:67`) | In place |
| TM-RSP-3 | I | Microsoft credentials sent to an attacker-chosen host | Hosts are module constants, never tenant configuration (`src/lg_sotf/integrations/microsoft/clouds.py:1-6`) | In place |
| TM-RSP-4 | D | Mass containment | Hourly cap per tenant and blast-radius limits; dry run by default (`src/lg_sotf/settings.py:325-327`) | In place |
| TM-RSP-5 | R | Who approved an action is unclear | Action ledger with status history and approver; every transition audited | In place |

### 2.8 Evidence tools (read-only investigation queries)

Today the evidence tools are threat-intelligence lookups (VirusTotal and
AbuseIPDB), the tenant's own alert history, and four templated queries on
the tenant's own Wazuh indexer: host activity, logon fan-out, process
lineage and prevalence (`src/lg_sotf/tools/wazuh/tools.py:1-27`; registered
tools that the analysis does not call yet, AI-E3.3). Each one is declared in the
tool registry and called through it (`src/lg_sotf/tools/registry.py:1-48`).
A tool does not load without a read-only risk class, a strict and bounded
parameter model, row, time and window caps and a declared egress. A call
validates its parameters first. It does not run a tool the calling tenant
switched off or whose setting cannot be read, nor a window longer than the
cap. While it runs, the tool is held to its time cap and to the one egress
boundary it declared. Every call is a trace step, and its result carries
the step's typed outcome (`success`, `empty` or `failed`), whether it may
be cut (`complete`) and the hashes of its input and output. AI-E2 adds
templated, read-only queries against Microsoft and SIEM sources. AI-E3
adds a planner that never sees raw tool output. [ADR-0014](adr/0014-investigation-skills.md)
(proposed) adds investigation skills, templated Wazuh indexer queries and
tenant reference material; rows TM-EVT-8 to TM-EVT-13 are its threats.

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-EVT-1 | I | Injected text makes the agent send arbitrary values to a third party | Lookup targets restricted to candidate ids built from extracted indicators (`src/lg_sotf/agents/analysis/react.py:24-27`); indicators validated and reduced, private addresses and internal domains never sent (`src/lg_sotf/tools/enrichment/providers.py:1-20`) | In place |
| TM-EVT-2 | T | Tool output carries instructions (indirect injection through evidence) | Results go in a separate `<tool_data>` block marked as untrusted (`src/lg_sotf/llm/prompting.py:421-427`); the model's reading of a result is never rule evidence | Partial. Quarantined reader producing typed facts planned (AI-E3.2); tool-output injection measured by the adversarial corpus v2 (AI-E6.1) |
| TM-EVT-3 | E | A tool performs a write or an unbounded query | Every tool runs through the tool registry and nowhere else (`tests/unit/architecture/test_tool_registry.py:1-14`). There is no write risk class. A tool without a strict, bounded parameter model, row, time and window caps, a declared egress and a per-tenant switch (third-party tools) does not load. On each call the parameters are validated first; the window, time and row caps are enforced; and the tool may cross only the egress boundary it declared, so a tool that stays on the platform reaches no outside connection and no registered write path (`src/lg_sotf/tools/registry.py:1-48`, INV-14) | Partial: in place for today's lookups and for the Wazuh templates, whose every search is held to a DSL allow-list and to `POST _search` (TM-EVT-10). A database write that is not behind an egress boundary is stopped by the runtime role and RLS, not by the registry. Free-form query guard planned (AI-E6.4) |
| TM-EVT-4 | I | One tenant's evidence returned to another | Enrichment caches keyed per tenant; history queries under `tenant_tx`; the tool switch is read with the run's own tenant id, fails closed on a malformed or unreadable setting, and is never cached from a call without the tenant's settings (INV-14) | In place. Per-tenant credentials for the Microsoft and SIEM tools planned (AI-E2) |
| TM-EVT-5 | D | Query cost or throttling exhausts a customer's API quota | ReAct step and wall-clock budgets (`src/lg_sotf/agents/analysis/react.py:8-19`) | Partial: per-investigation money budgets planned (AI-E3.3) |
| TM-EVT-6 | R | An investigation cannot be replayed | Evidence pack with signed digest (`src/lg_sotf/compliance/evidence.py:22`) | Partial: evidence ledger and record/replay cassettes planned (AI-E1.3, AI-E1.4) |
| TM-EVT-7 | E | Claim from tool output treated as corroboration | Only rule-derived indicators corroborate (`src/lg_sotf/agents/analysis/base.py:15-28`) | In place. Weights for tool-observed facts planned (AI-E3.5) with the critic's citation check (AI-E3.4) |
| TM-EVT-8 | T | Instructions in Wazuh fields (service name, command line, user or workstation name) steer the planner to a benign hypothesis | Facts rendered as untrusted data; closed action space (optional query ids and hypothesis ids only); a close rests on the deterministic proof and the checker, never on the model's words; a gated `wazuh-field-injection` adversarial family | Partial: a Wazuh field reaches a fact only as a typed value cut to the schema's length, never as text to interpret; secrets in command lines are masked; and no field value can change a query (TM-EVT-10; `src/lg_sotf/tools/wazuh/mappers.py:1-13`, INT3.4). Rendering facts as untrusted data, the closed action space, the checker and the adversarial family planned (AI-E3.3, AI-E3.4, AI-E3.8b) |
| TM-EVT-9 | I | An evidence query reads another customer's events on a shared Wazuh cluster | The indexer a call reaches is the Wazuh source of the run's own alert, read under the run's tenant (RLS), with that source's index pattern and stored credentials; no parameter names a tenant, a source, a URL or an index (`src/lg_sotf/ingestion/wazuh_indexer.py:1-16`, INV-14). The client puts the tenant's scope filter in front of every search when one is configured. Per-tenant indexer user and DLS role (INT3.2); a shared source without a scope is refused; negative DLS test per tenant | Partial: a call reads exactly what the tenant's pull source reads, no more (INT3.4). No source setting provides an agent-group or label scope yet and a source cannot be marked shared, so on a cluster shared between customers the separation is the customer's index pattern and indexer user until the DLS role, the scope setting and the refusal land (INT3.2) |
| TM-EVT-10 | E | A parameter widens a Wazuh query, or a tool writes | Typed, bounded parameters; a value is only ever the right-hand side of a `term` or `terms` clause or a bound of the time `range`, so a quote, a wildcard, JSON or a script in it is one whole value that matches nothing. Every search body is checked against an allow-list before it is run (no `script`, `query_string`, `wildcard`, `regexp`, `should` or `must_not`; allow-listed fields in clauses, aggregations, sort and `_source`; fixed `size`, `timeout` and `terminate_after`), and the client can only send `POST /<index>/_search` to the source's own index pattern: the request URL is built from the scheme, host and port of the source's URL, and a source URL with a path or a query is refused (`src/lg_sotf/tools/wazuh/dsl.py:1-22`, `src/lg_sotf/tools/wazuh/indexer.py:1-19`). A caller cannot narrow what a fact reports: a logon fan-out always reads every outcome and logon type. The one clause option is `case_insensitive`, on Windows user and host names only; read-only indexer role; row, time and window caps | In place (INT3.4, INV-14): `tests/unit/tools/wazuh/test_templates.py` generates parameters, hostile ones included, and reads every body that comes out. The read-only indexer role is the customer's to grant: the tools need what the pull source needs (`indices:data/read/search` on the alert indices) |
| TM-EVT-11 | D | Investigations overload the customer's indexer | Per-tenant concurrency, a per-investigation query budget, `timeout` and `terminate_after` on every query, a circuit breaker | Partial: every search carries `timeout: 5s` and `terminate_after`, returns at most 50 rows and 50 buckets, and at most two run at once per source; a failed search is never retried; a call is held to the registry's time cap (INT3.4). The per-investigation query budget and the circuit breaker planned (AI-E3.3) |
| TM-EVT-12 | T | A truncated, failed or premature query reads as "nothing happened" | `complete` computed per fact (timeouts, failed shards, row caps, cut aggregations, open windows); three-valued predicates fail closed; the settle delay; incomplete required evidence escalates | Partial: every tool result and its stored trace step carry a typed outcome, so `empty` (ran, matched nothing) is never `failed` (refused, timed out, raised, over a cap, or no answer from the source); a result that holds as many rows as its cap is marked not `complete` (AI-E2.1, INV-14). The Wazuh tools compute `complete` per fact and per result: false when the indexer timed out, stopped at `terminate_after` or not every shard answered (a failed or an unallocated one), when a list was cut by a cap, when a process's ancestry was cut at the asked depth or several processes matched a lineage, when the window had not closed (its end is younger than the source's ingest lag) or when the index does not reach back to the window's start; a search that matched nothing but did not finish, an unreachable or refusing indexer, any answer but an HTTP 200, a response without an aggregation that was asked for and a pattern that matches no index are `failed`, never `empty` (INT3.4). The predicates and the checker planned (AI-E3.4) |
| TM-EVT-13 | I | Case memory or guidance notes leak across tenants | Forced RLS (INV-01), reads under `tenant_tx`, no cross-tenant retrieval or embeddings; cross-tenant learning only through aggregated skill releases | Planned (AI-E4.3, AI-E3.9) |

### 2.9 MCP server

Phases 0 and 0.5 ship: `lg-sotf mcp` over stdio, a client of the REST API.
The remote endpoint with OAuth (Phases 1b–3) is designed but not built.

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-MCP-1 | E | Injected alert text steers the client to approve, decide or contain | No MCP tool approves or decides; the REST routes refuse API keys (`src/lg_sotf/api/auth/deps.py:43-50`); the server holds only an API key | In place |
| TM-MCP-2 | T | Tool results carry instructions or hidden characters | Results wrapped as untrusted data, `<` and `>` escaped, invisible characters removed or escaped (`src/lg_sotf/mcp/shaping.py:55`, `src/lg_sotf/mcp/shaping.py:107-125`, `src/lg_sotf/mcp/shaping.py:227`) | In place (a mitigation, not a guarantee) |
| TM-MCP-3 | I | API key leaks through the shell or command line | Key file refused unless owner-only and a regular file (`src/lg_sotf/mcp/command.py:58-62`); never a command-line argument | In place |
| TM-MCP-4 | I | Key forwarded to another host | HTTPS required except loopback (`src/lg_sotf/mcp/client.py:80-97`); no redirects, proxy settings ignored (`src/lg_sotf/mcp/client.py:150-156`) | In place |
| TM-MCP-5 | I | Exfiltration through the client's own tools (the lethal trifecta) | Client hardening profile in [mcp.md](mcp.md#security); the server cannot remove that leg | Partial by design |
| TM-MCP-6 | T | Test alerts trigger real actions | Install-level dry run; tester keys `ingest`+`read` only | Partial: server-side QA tenants and rehearsal routing planned (MCP design Phase 1a) |
| TM-MCP-7 | T | A committed `.mcp.json` sends keys to an attacker program | CODEOWNERS on MCP config and `src/lg_sotf/mcp/` (`.github/CODEOWNERS:18-27`) | In place, effective with "Require review from Code Owners" |
| TM-MCP-8 | D | Tool-call floods | At most 4 running and 32 queued calls; response size caps (`src/lg_sotf/mcp/server.py:50-51`, `src/lg_sotf/settings.py:364-365`) | In place |
| TM-MCP-9 | S/E | Remote MCP token theft, consent phishing, cross-tenant pivot | Design section 8.1, threats 5–10 and 14 | Planned (INT5.4a–c, MCP design Phases 1b–3) |
| TM-MCP-10 | T | Poisoned external MCP servers used as evidence (MCP-in) | Allow-listed tools, outputs quarantined | Planned (AI-E7.1, AI-E3.2) |

### 2.10 MSSP delegation

Today an MSSP operator is a platform admin. With `X-Tenant-ID` the operator
can read and configure a customer tenant, and each request is audited in
that tenant (`src/lg_sotf/api/auth/authenticate.py:397-413`). Claims,
decisions and approvals are refused under a switch (`home_tenant_only`,
`src/lg_sotf/api/auth/deps.py:61-62`). ARCH-E4.1 replaces this with
organisations and grants.

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-MSP-1 | E | Platform admin has unbounded access to every tenant | Audit per access; no decisions under a switch | Partial. Organisation model with scoped grants and RLS on grants planned (ARCH-E4.1a) |
| TM-MSP-2 | I | A read path ignores grants and leaks another customer's data | RLS per tenant | Planned: read paths under grants on every router (ARCH-E4.1b); cross-tenant leak suite over every route (ARCH-E4.1d) |
| TM-MSP-3 | E | MSSP analyst decides for a customer without authority | Refused today (`src/lg_sotf/api/auth/deps.py:61-62`) | Planned: write paths and decisions under grants with dual audit (ARCH-E4.1c) |
| TM-MSP-4 | E | WebSocket, MCP or API key outlives a revoked grant | WebSocket re-check every 15 s (TM-RD-1) | Planned: WS, MCP and API keys under grants (ARCH-E4.1d) |
| TM-MSP-5 | R | Customer cannot see or revoke MSSP access | Audit entries `platform_admin.tenant_access` in the customer's chain | Planned: customer grant register and revoke, expiry, JIT reason, co-approval (SEC6.2) |
| TM-MSP-6 | S | Customer identities mixed under one install-wide IdP | One OIDC issuer per install (`src/lg_sotf/settings.py:184`) | Planned: one IdP per tenant bound to its issuer (SEC6.1) |
| TM-MSP-7 | E | Break-glass access is silent | The audit entry `auth.break_glass_used` and one email per active platform admin are written in one transaction before the session is issued; if either fails, so does the sign-in (`src/lg_sotf/services/break_glass.py:29-70`). The route is mounted only while the alert will be delivered: the credential hash, SMTP and the scheduler's delivery job (`src/lg_sotf/settings.py:560-581`, `src/lg_sotf/api/app.py:168-176`). The alert rows belong to no integration, so no tenant admin can disable them; delivery retries every SMTP error, and an alert given up is an error log and the metric `lgsotf_security_alerts_undelivered_total` (`src/lg_sotf/integrations/delivery.py:288-303`). Every audit entry of the session carries `auth_method: break_glass`. `lg-sotf reset-mfa` is audited as `auth.mfa_reset` | In place (SEC6.5). Procedure and drill: [runbooks/break-glass.md](runbooks/break-glass.md) |
| TM-MSP-8 | I | Erased customer data recoverable from backups | Erasure deletes rows and Redis keys and keeps the audit log (`src/lg_sotf/compliance/tenant_data.py:435`) | Partial: crypto-shredding with per-tenant KEKs planned (ARCH-E4.4, SEC5.1) |
| TM-MSP-9 | S/E | The sealed break-glass credential is stolen or guessed: a platform-admin session without a password or MFA | Off unless the operator configures the credential's argon2id hash; no API or tenant setting enables it, and off the route does not exist (`src/lg_sotf/api/auth/break_glass.py:78-95`). The session is one access token of at most 15 minutes with no refresh token. It honours no MSSP grant, so it cannot decide or approve for a customer (`src/lg_sotf/api/auth/authenticate.py:444-447`). Every use alerts all platform admins (TM-MSP-7). Failed attempts are rate-limited per address, failures only (`src/lg_sotf/api/routers/auth.py:167-176`), and audited as `auth.break_glass_failed` without storing what the caller typed. The credential is 256 bits of randomness and only its hash is deployed | In place (SEC6.5). Residual: until the alert is acted on, the holder has platform-admin API access for the session's lifetime and can create accounts or API keys that outlive it (their audit entries are marked); rotate after every use (runbook) |

### 2.11 Web UI and reverse proxy

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-WEB-1 | T | XSS through alert content | CSP `default-src 'none'; script-src 'self'` and other headers from the frontend entrypoint (`src/lg_front/docker/entrypoint.sh:123-134`) | In place |
| TM-WEB-2 | I | Tokens in logs (OIDC codes, WebSocket query tokens) | nginx logs `$uri` without the query string (`src/lg_front/docker/nginx.conf:29-33`); the VM Caddy edge disables access logs (`deploy/vm/caddy/Caddyfile.tmpl:6-14`) | In place for shipped proxies; your own proxy: HG-PX-5 |
| TM-WEB-3 | S | Forged `X-Forwarded-For` | nginx honours it only from `LG_SOTF_TRUSTED_PROXIES` (`src/lg_front/docker/entrypoint.sh:161-163`) | In place |
| TM-WEB-4 | I | Plain HTTP | Secure cookies required in production (`src/lg_sotf/settings.py:548-549`); HSTS when configured | In place; TLS is the operator's (HG-PX-1) |

### 2.12 CI/CD and supply chain

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-CI-1 | T | A tampered image is deployed | Keyless cosign signatures and SLSA provenance, made in a job that runs no repository code (`.github/workflows/release-images.yml:154-204`); the deploy verifies signer identity and issuer (`.github/workflows/deploy.yml:229-232`) | In place (SEC1.1) |
| TM-CI-2 | T | Vulnerable or malicious dependency | Pinned requirements, pip-audit, Bandit, gitleaks per change and over full history (`.github/workflows/ci.yml:296-337`); Dependabot; an admission checklist for new dependencies and patch SLAs (docs/dependency-policy.md) | Partial: image CVE gate and digest-pinned base images planned (SEC1.3); SBOM and VEX as release assets planned (SEC1.2) |
| TM-CI-3 | E | A change switches off a guard (baselines, ratchets, workflows) | CODEOWNERS on workflows, CI scripts and pinned dependencies (`.github/CODEOWNERS:6-16`) | In place, with branch protection |
| TM-CI-4 | E | Container escape or privilege inside the image | Non-root uid 10001, no setuid binaries, no pip (`docker/Dockerfile:104-118`) | In place |
| TM-CI-5 | T | Air-gapped bundle altered in transit | `SHA256SUMS` plus its hash sent out of band | Partial: signed bundle and signed Helm OCI artifact planned (SEC1.4) |
| TM-CI-6 | E | AI coding agent introduces a backdoor | CI gates, CODEOWNERS, protected `main` | Partial: AI-coding-agent policy and SSDF attestation planned (SEC3.2); CodeQL and Scorecard planned (SEC1.5) |
| TM-CI-7 | T | A release or channel tag points at an untested or unsigned image | The release train tags only commits whose CI passed, including the N-1 upgrade and install rehearsals (`.github/workflows/release-train.yml:50-53`), and verifies both digests exactly like the deploy before anything moves (`.github/workflows/release-train.yml:137-157`); the job that moves tags runs no repository code and holds no OIDC token (`.github/workflows/release-train.yml:159-172`); `v*` tags never move | In place (ARCH-E1.5); tag rulesets and the `release` environment are repository settings (docs/releases.md) |

### 2.13 Secrets, keys and backups

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-KEY-1 | I | Published placeholder secrets used in production | Start-up refuses placeholders and weak secrets (`src/lg_sotf/security/insecure.py:92-107`, `src/lg_sotf/settings.py:582-586`) | In place |
| TM-KEY-2 | I | Secrets in Helm values or ConfigMaps | Values schema rejects secret-bearing keys (`deploy/helm/lg-sotf/values.schema.json:8-9`) | In place |
| TM-KEY-3 | I | Backup gives keys and data together | Keys documented as stored apart from dumps | Partial: operator procedure (HG-PG-8) |

### 2.14 Vulnerability Operations Center

Nothing of the VOC ships yet. [ADR-0016](adr/0016-vulnerability-operations-center.md) adds it as the
first platform module: a shared asset inventory, vulnerability findings from Wazuh agents, a shared
read-only store of advisory feeds, a deterministic priority, remediation cases, exceptions and a
per-tenant evidence pack. Release 1 runs no active scan; external discovery and scanning arrive with
release 2 (epics `VOC2-*`), and TM-VOC-4 and TM-VOC-5 are their threats. The stories are in
[design/voc-stories.md](design/voc-stories.md).

| ID | STRIDE | Threat | Controls | Status |
|---|---|---|---|---|
| TM-VOC-1 | I/E | Scanner credentials are stolen or over-privileged | Release 1 holds only read-only API credentials (an indexer read role, a read-only Wazuh server API role), encrypted in the source row, never returned, set by a tenant admin and not under a grant. The platform never stores a credential that logs in to a scanned host: authenticated network scanning keeps credentials in the integrated scanner | Planned (VOC1.5, VOC1.12) |
| TM-VOC-2 | I | One tenant's findings, assets or exceptions reach another | Forced RLS on every VOC tenant table (INV-01); the shared feed schema holds no tenant data and no tenant table references it; a per-tenant scope filter and document-level security on shared Wazuh clusters (TM-EVT-9); the cross-tenant leak suite covers every VOC route; no signal is shared across tenants | Planned (VOC1.1, VOC1.6, VOC1.11, VOC1.12) |
| TM-VOC-3 | T | A poisoned or replayed feed hides an exploited vulnerability, or raises every priority | Feed hosts are constants, never configuration; HTTPS through the egress policy; schema validation and sanity gates per feed; a disappearance needs two snapshots a day apart; snapshots are immutable and hashed and every score names its snapshot; a rejected snapshot changes no score; offline bundles are signed (Ed25519) and refused when older than the active data | Planned (VOC1.7, VOC1.10) |
| TM-VOC-4 | E/D | A tenant aims a scan at systems it does not control, or at the operator's own network | No active scanning in release 1. Then: proof of control for external targets; an allow-list set by the platform operator, not the tenant; private, loopback, link-local and metadata addresses refused for external scope; rate limits, non-intrusive templates only, scan windows, an audited requester, a kill switch | Planned (VOC2-A, VOC2-B) |
| TM-VOC-5 | I/E | SSRF through discovery: a tenant-supplied name resolves or redirects into the platform's network | Scanners run in a separate role and image with no route to PostgreSQL, Redis or the model; every resolved address is checked against the egress policy at connect time and the connection pinned to it; redirects are validated again; results return as data over the queue | Planned (VOC2-A) |
| TM-VOC-6 | T | Text in a finding, a package name, a host name or an advisory steers a model | A canonical finding with bounded fields; feed and finding text only inside the untrusted-data block; the assistant tasks have a closed action space and no write path; no model output is an input to the score | Planned (VOC1.11, VOC1.13, VOC2-G) |
| TM-VOC-7 | T | A finding reads as fixed because a scan was missing, partial or rebuilt | A finding is fixed only when two consecutive runs that covered its asset no longer find it; partial and failed runs prove nothing; a run that would fix a large share of a tenant's findings at once is held; no route sets `fixed`; a resolved ticket is not evidence | Planned (VOC1.17) |
| TM-VOC-8 | E/R | An exception hides a risk: self-approval, no end date, approval by the provider | Approval by a second person holding the tenant's admin role, never under a grant; a mandatory, bounded review date; expiry returns the findings to open; every exception is in the register; audited | Planned (VOC1.18) |
| TM-VOC-9 | T | A compromised host reports a clean software inventory, so its findings disappear | None for agent-based detection: the agent reports what the host says. The coverage register names the detection method per asset | Accepted for release 1; a network cross-check for critical assets is planned (VOC3-E) |
| TM-VOC-10 | D | Vulnerability findings flood the SOC queue | A finding reaches the SOC only when it is exploited, on an internet-facing asset and open; once per finding; capped per tenant per day, with one summary item beyond the cap | Planned (VOC1.21) |
| TM-VOC-11 | T | An attacker-chosen host name links an alert to another asset, or creates a false asset | A host seen in an alert never creates an asset; the exposure tool resolves only the detector-written reporting host; a weak identifier never merges two live strong identifiers; an ambiguous resolution is an incomplete fact | Planned (VOC1.1, VOC1.19) |
| TM-VOC-12 | I | The vulnerability register leaves the tenant: an export, a model provider, a route without an entitlement | The evidence pack export is an admin action, audited and sealed; the assistant tasks are off by default and use the tenant's model routing; every VOC route checks the entitlement on the server | Planned (VOC1.3, VOC1.22) |

## 3. OWASP Top 10 for Agentic Applications (2026)

| ID | Risk | Where it applies | Controls | Status |
|---|---|---|---|---|
| ASI01 | Agent Goal Hijack | Alert text and tool output steering triage, analysis or the MCP client | TM-WRK-1, TM-WRK-2, TM-EVT-2, TM-MCP-1, TM-MCP-2. The model cannot close high-severity alerts or contain on its own | In place; measured by the adversarial corpus v2 in CI (AI-E6.1, [evaluation.md](evaluation.md#adversarial-corpus-v2)) |
| ASI02 | Tool Misuse & Exploitation | Threat-intel lookups, future evidence tools, MCP tools | Candidate-only lookups (TM-EVT-1); tool registry with read-only risk classes, strict schemas, enforced caps and egress (TM-EVT-3); read-only MCP catalogue; no write tool for decisions | Partial. Tool-output and response-steering families of the adversarial corpus v2 (AI-E6.1) |
| ASI03 | Identity & Privilege Abuse | API keys held by agents, MSSP operators, platform admins | Scoped keys refused on decisions (TM-API-2); `home_tenant_only` (TM-MSP-3) | Partial: grants (ARCH-E4.1), per-tenant IdP (SEC6.1), WebAuthn for platform admins (SEC6.4) |
| ASI04 | Agentic Supply Chain Vulnerabilities | LangChain and LangGraph, MCP SDK, model providers, external MCP servers | Pinned dependencies and scanners (TM-CI-2); signed images (TM-CI-1); MCP-in not built | Partial: SBOM/VEX (SEC1.2), Trivy (SEC1.3), dependency admission policy (SEC2.3) |
| ASI05 | Unexpected Code Execution (RCE) | Model output, normaliser output | The model selects no code path: structured output only (TM-WRK-7); no tool runs code or shell; read-only root filesystem | In place |
| ASI06 | Memory & Context Poisoning | Verdict cache, suppression suggestions, future tenant memory | Verdict cache only from two different analysts' decisions per verdict key, bounded to the decided severity, blocked for 7 days after a true positive on the key or its fingerprint (security.md section 5, TM-WRK-10) | In place for the cache. Injected history answers are in the adversarial corpus v2 (AI-E6.1). Tenant memory admits analyst-confirmed cases only, planned (AI-E4.1, AI-E4.3) |
| ASI07 | Insecure Inter-Agent Communication | Agents pass state through the LangGraph state, not messages; MCP client to server | State is typed and checkpointed under RLS; MCP over stdio to the REST API with an API key | In place. A2A is out of scope (not built) |
| ASI08 | Cascading Failures | Model outage, provider throttling, Redis loss | Refusals and failures escalate to an analyst; rules-only fallback when the budget is exhausted; orphan sweep (TM-RD-3) | In place |
| ASI09 | Human-Agent Trust Exploitation | Analysts over-trusting a plausible narrative | Reasoning shown as untrusted text; model-only containment needs approval; rule evidence shown separately | Partial: critic with citation check (AI-E3.4), AI system card (AI-E6.2) |
| ASI10 | Rogue Agents | A model or MCP client acting outside policy | Policy is deterministic code, not prompts; dry run by default; per-tenant autonomy | Partial: per-tenant kill switches (SEC9.3), invariant registry and `verify-invariants` (SEC9.1) |

## 4. MITRE ATLAS

| Technique | Where | Controls |
|---|---|---|
| AML.T0051.001 LLM Prompt Injection: Indirect | Alert fields, tool output, MCP results | TM-WRK-1, TM-EVT-2, TM-MCP-2 |
| AML.T0051.000 LLM Prompt Injection: Direct | Analyst chat-style input is not offered; MCP client prompts | Out of the server's control; server-side policy (TM-MCP-1) |
| AML.T0054 LLM Jailbreak | Same channels as injection | Structured output and deterministic routing make a jailbroken answer one input among rule evidence (TM-WRK-2, TM-WRK-3) |
| AML.T0053 AI Agent Tool Invocation | ReAct lookups, MCP tools | TM-EVT-1, TM-EVT-3, TM-MCP-1 |
| AML.T0086 Exfiltration via AI Agent Tool Invocation | Lookups to third parties; MCP client tools | TM-EVT-1 (no free-form values leave); TM-MCP-5 (client profile) |
| AML.T0057 LLM Data Leakage | Model provider receives alert data | TM-WRK-4; provider choice and `llm.enabled=false` (rules only) |
| AML.T0056 Extract LLM System Prompt | Prompts are public in the repository | Not a secret; no credential is placed in a prompt |
| AML.T0080 AI Agent Context Poisoning | Verdict cache, future tenant memory | ASI06 row |
| AML.T0070 RAG Poisoning | Not applicable today (no retrieval); similar-case retrieval planned | Analyst-confirmed cases only (AI-E4.3) |
| AML.T0034 Cost Harvesting | Alert floods, long investigations | TM-WRK-6, TM-EVT-5 |
| AML.T0029 Denial of AI Service | Provider outage or throttling | ASI08 row; failures escalate |
| AML.T0015 Evade AI Model | Attacker shapes activity to look benign | Rules decide what text cannot; high severity never auto-closes; measured by the adversarial eval split. Benign words from attacker-named objects in a title are not evidence (TM-WRK-2; title-camouflage family, gated since AI-E6.3) |
| AML.T0010 AI Supply Chain Compromise | Model provider, SDKs, images | TM-CI-1, TM-CI-2; model provenance recorded per step |

ATLAS IDs follow the public ATLAS matrix as of 2026-11; check
[atlas.mitre.org](https://atlas.mitre.org/) when you map new rows.

## 5. Residual risks accepted for this release

* Personal data reaches the configured model provider (TM-WRK-4).
* Rate limits fail open when Redis is unavailable (TM-API-5).
* Platform admins are all-powerful across tenants until ARCH-E4.1 ships
  (TM-MSP-1). Keep their number small, require MFA (on by default in
  production) and review `platform_admin.tenant_access` audit entries.
* The MCP client can exfiltrate what it reads with its own tools
  (TM-MCP-5).
* No third-party penetration test yet. One is planned after the
  organisation model ships (SEC3.4a).
* Microsoft connectors are not yet validated in a real tenant (AI-E2.6,
  INT1). Treat them as experimental.

## 6. Out of scope

These are the same as in security.md: a compromised host, container runtime,
database server or Kubernetes control plane; the SOAR platform that
receives webhooks; and the model provider's own handling of prompts.
Self-hosted installs keep the vendor out of the data path, so the vendor is
not a processor (see [compliance.md](compliance.md)).

## 7. Gate per epic

An epic that changes an attack surface cannot close until this document
covers it. The gate has three steps:

1. **Before the epic's first T3 story merges**, its threats get rows in
   section 2, with status *Planned (story ID)*. A new component gets a new
   STRIDE table.
2. **When each story merges**, its rows move to *In place* or *Partial* with
   `path:line` references. The docs test checks that every referenced file
   exists.
3. **Before the epic closes**, the OWASP Agentic and ATLAS rows it touches
   are updated, and the reviewer of the last story signs off in the PR.

| Epic | Surface | Rows it owns | Gate status |
|---|---|---|---|
| ARCH-E1 Upgrade, recovery and release safety | Graph versions, upgrades | TM-SCH-*, TM-CI-* | Rows present |
| ARCH-E4 MSSP and enterprise identity | Organisations, grants, SAML, SCIM, KMS | TM-MSP-1 to TM-MSP-8, TM-DB-4 | Rows present (planned) |
| ARCH-E8 Durable events and storage tiers | Object store, WORM audit export | TM-DB-3; add TM-OBJ-* | Add rows before the first story |
| ARCH-E9 Control plane and cells | Cell registry, cross-cell auth | Add a new STRIDE table | Add rows before the first story |
| AI-E1 Evaluation and trace foundation | Trace store, prompt registry, shadow mode | TM-WRK-8, TM-WRK-10, TM-WRK-11, TM-WRK-12, TM-EVT-6 | Rows present |
| AI-E2 Tool registry and Microsoft read tools | Evidence tools | TM-EVT-1 to TM-EVT-7 | Rows present (planned) |
| AI-E3 Investigation subgraph | Planner, quarantined reader, critic | TM-EVT-2, TM-EVT-5, TM-EVT-7, ASI01, ASI09 | Rows present (planned) |
| AI-E4 Tenant memory and feedback | Memory, retrieval, calibration | ASI06, AML.T0070, AML.T0080 | Add TM-MEM-* before the first story |
| AI-E5 Economics and sovereignty | Per-tenant model routing, BYO keys | TM-WRK-4, TM-WRK-5 | Add rows before the first story |
| AI-E6 Safety hardening and compliance | Adversarial corpus, system card, query guard | ASI01, ASI09, TM-EVT-3 | Rows present |
| AI-E7 Ecosystem (MCP-in) | External MCP servers | TM-MCP-10, ASI04 | Rows present (planned) |
| INT5 MCP ecosystem | Remote MCP-out | TM-MCP-9 | Rows present (planned) |
| SEC1 Supply chain and release integrity | CI, images, bundles | TM-CI-1 to TM-CI-6 | Rows present |
| SEC5 Keys and tokens | KEKs, JWT signing | TM-API-1, TM-DB-4, TM-KEY-* | Rows present (planned) |
| SEC6 MSSP identity hardening | IdP per tenant, grants UX, break-glass | TM-MSP-5 to TM-MSP-7, TM-MSP-9 | Rows present (break-glass in place, the rest planned) |
| SEC9 AI safety evidence | Invariants ([invariants.md](invariants.md)), kill switches | ASI10 | Rows present; invariant registry in place (SEC9.1) |
| INT1–INT4 connectors | New sources and response targets | TM-ING-*, TM-RSP-* | Add a row per new connector that holds credentials |
| VOC1 Vulnerability Operations Center, release 1 | Asset inventory, findings, shared feed store, exceptions, evidence pack | TM-VOC-1 to TM-VOC-3, TM-VOC-6 to TM-VOC-12 | Rows present (planned) |
| VOC2 External discovery and scanning | Scan targets, scanner role | TM-VOC-4, TM-VOC-5 | Rows present (planned) |

Stories of tier T3 (authorisation, RLS, migrations, signing, response
execution, the LLM tool boundary) cite the rows they change in their
threat note.
