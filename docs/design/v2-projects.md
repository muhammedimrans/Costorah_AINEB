# Costorah v2: projects

**Status:** approved; M1 to M7 are built and tested on `v2`; the merge into `main` is a pull request for review. The open questions in section 13 use this doc's defaults until answered.
**Branch:** `v2`. Merges into `main` only once everything in [Tests that prove isolation](#9-tests-that-prove-isolation) passes on the Google Cloud lab.
**Date:** 11 December 2026

## 1. What and why

Today one Costorah deployment serves one company. It has one list of routes and one list of approvers, and every console user sees everything. Console users are either an administrator or a read-only viewer.

v2 adds **projects**. A project is a team's own slice of the gateway: its agents, the APIs those agents may call, the rules for each API, who approves risky actions, and its own logs. People only see the projects they belong to. A team can run its own setup, but it can't loosen the company's security on its own, and it can't see or touch another team's project.

### Goals

1. A project owner can request a project. A company admin approves it before it exists on any gateway.
2. Each project has members (read-only), one or two project admins (configure routes and rules), and approvers (decide on held agent actions).
3. A change that loosens security always needs a second person. A high-risk change needs a company admin.
4. One project cannot see, change, approve, block or call into another. Tests prove this, and the attack runner keeps checking it in production.
5. Company-wide rules (the baseline) can be tightened by a project but never loosened.

### Not in v2

- A hosted, multi-company Costorah. v2 is several projects inside **one** company's deployment. A hosted control plane, with the gateways running at the customer, comes after real customers ask for it.
- Billing, quotas per plan, self-service signup.
- A new token format. Phase 1 works with today's passes (see [5.1](#51-which-project-a-pass-belongs-to)).

## 2. Roles

| Role | Who | What they do |
|---|---|---|
| **Company admin** | The security or platform team | Approves new projects and high-risk changes. Sets the baseline. Can see and stop everything. |
| **Project owner** | The team lead who asked for the project | Accountable for it. Manages its people: members, approvers, project admins. Can block an agent in the project. |
| **Project admin** (1–2, default limit 2) | Engineers on the team | Configure the project: routes, upstream APIs, rules, watch-only and enforce. Approve each other's changes. |
| **Approver** | The person an agent works for, or someone named for it | Approves or denies a **held agent action**, signing with their own key on their phone. |
| **Member** | Anyone else on the team | Read-only: events, agents, people, approvals waiting, audit, without request bodies by default. |

Three rules hold across these roles:

1. **Writing rules and approving actions are separate.** A project admin writes "payments need approval". An approver approves this particular payment, with their own Ed25519 key. One person can hold both roles if the owner assigns both, but they don't get approval rights by being a project admin. The console can never approve on anyone's behalf (true today, kept).
2. **Loosening needs a second person.** See [4.3](#43-route-and-rule-changes).
3. **Members don't see request bodies by default.** Bodies can carry account numbers and personal data. The owner can turn bodies on for members, and every change to that setting is logged.

One person can hold several roles in a project, for example owner and project admin. The company admin role is company-wide and is never granted by a project.

## 3. Who can do what

| Action | Company admin | Owner | Project admin | Approver | Member |
|---|:-:|:-:|:-:|:-:|:-:|
| Request a new project | ✓ | ✓ | ✓ | | |
| Approve or reject a project request | ✓ | | | | |
| Archive a project | ✓ | ✓ (request) | | | |
| Add or remove members and approvers | ✓ | ✓ | | | |
| Add or remove project admins (max 2) | ✓ | ✓ | | | |
| Transfer ownership | ✓ | ✓ | | | |
| Propose a route or rule change | | | ✓ | | |
| Apply a **tightening** change | ✓ | | ✓ | | |
| Approve a **loosening** change | ✓ | | ✓ (not their own) | | |
| Approve a **high-risk** change | ✓ (not their own) | | | | |
| Move a route from watch-only to enforce | ✓ | | ✓ | | |
| Roll back the project to an earlier release | ✓ | | ✓ | | |
| Approve or deny a held agent action | | | | ✓ (own key) | |
| Deny a held agent action | ✓ | ✓ | ✓ | ✓ | |
| Block or unblock an agent or person in the project | ✓ | ✓ | ✓ | | |
| Cancel (revoke) an agent or person everywhere | ✓ | | | | |
| Create a project API key | ✓ | ✓ | ✓ | | |
| See events, agents, people, waiting approvals, audit | ✓ | ✓ | ✓ | ✓ | ✓ |
| See request bodies | ✓ | ✓ | ✓ | ✓ (what they approve) | if the owner allows |
| Export the project's audit log | ✓ | ✓ | ✓ | | |

Anyone may deny a held action, because denying is always safe. Only an approver's signature can approve one.

## 4. Flows

### 4.1 A new project

```
Requested ──(company admin approves)──▶ Active ──(owner asks, company admin confirms)──▶ Archived
    │
    └──(company admin rejects, with a reason)──▶ Rejected
```

1. The requester (a future owner or project admin) fills in:
   - name and purpose;
   - the owner, and up to two project admins;
   - the **agent prefix**, e.g. `spiffe://acme/agent/finance/`, which all of the project's agents live under;
   - the first routes they expect to need (optional, reviewed later as normal changes).
2. Company admins see it in **Projects → Requests**. The console checks before approval:
   - the agent prefix doesn't overlap another project's (neither is a prefix of the other);
   - the name is unique;
   - the owner and admins exist in the identity provider.
3. On approval, the project is created on every gateway as an empty, closed project: no routes, so every request is refused. People are added, and the owner gets a notification.
4. Archiving stops all of the project's agents at once (block by project), keeps its audit log, and frees nothing that another project could reuse. Prefixes and names stay reserved.

### 4.2 People

- The owner adds members, approvers and up to two project admins by email address or identity provider group.
- Group-based membership is preferred. When someone leaves the company, the identity provider's "account disabled" signal (already received by the identity service through Shared Signals) removes them from every project.
- If the owner is removed, the project shows a warning to company admins, who assign a new owner. A project is never left without an owner.
- Approvers enroll their own key, as today (`aineb-tool enroll` signs the challenge the console shows, proving they hold the key). An approver key belongs to **one project**.

### 4.3 Route and rule changes

Every change is a **change request** with an author, a diff and a risk level. The system works out the risk from the diff itself, and the author's description is never trusted.

| Risk | Examples | Who can apply it |
|---|---|---|
| **Tightens** | close a route; add an approval step; Allow → NeedsApproval; NeedsApproval → Deny; WAF monitor → enforce; lower a rate limit | Any project admin, immediately |
| **Loosens** | open a new route; NeedsApproval → Allow; Deny → anything; WAF enforce → monitor/off; raise a rate limit; add a method | The **other** project admin, or a company admin (never the author) |
| **High** | a route whose effect is `money` or `write_irreversible`; a new or changed upstream address; any private, loopback or link-local upstream; turning bodies on for members | A company admin, not the author |

After approval:

1. A loosening or high-risk change runs in **watch-only** first. The gateway records what it *would* have decided, and nothing is enforced. The console shows the counts.
2. A project admin moves it to **enforce**. That produces a new **signed project release**, and the previous release stays available for one-click rollback. Releases and rollback already exist in the gateway; v2 scopes them to a project.
3. A rollback counts as a tightening change if it returns to stricter rules. Otherwise it is classified like any other change.

### 4.4 Held agent actions

These work as today, scoped to the project:

- The held action appears in the project's approvals inbox. Only that project's approvers can approve it, with a signature over exactly that request. An approval signed by another project's approver is refused, even if the key is valid.
- Anyone in the project except members can deny.

### 4.5 Stopping agents

| Who | Can stop |
|---|---|
| Project owner or admin | An agent or person **in this project**, on every gateway (a project-scoped block). |
| Company admin | Anything: cancel an agent, a person or a pass everywhere (revocation authority, as today); block a whole project. |

A project-scoped block of a person stops that person's agents in this project only. Their agents in other projects keep working.

## 5. How the gateway enforces it

The control plane (projects, people, change requests) can have bugs. **The gateway enforces isolation on its own**, so a control-plane bug cannot make one project's agent reach another project's routes.

### 5.1 Which project a pass belongs to

Phase 1 changes no token format. A pass already carries an `agent` claim signed by the identity service, for example `spiffe://acme/agent/finance/invoice-bot`. Every project owns one **agent prefix**, and prefixes never overlap. That lets the gateway map `agent → project` with no ambiguity.

- The identity service only issues a pass for an agent under the prefix of a project the person has a grant in. Grants gain a `project` field, and a project admin can only create grants inside their own prefix.
- Platform agents (OAuth + DPoP) are mapped by client id, and that mapping gains a `project`.
- An agent whose ID matches no project is refused with a new reason, `NoProject`.

**Later (open question):** an explicit `project` claim in a new token version, so the mapping no longer depends on naming. Gateways would accept both versions during the switch.

### 5.2 Routes belong to a project

Today every route sends traffic to one upstream (`upstream` in `gateway.json`). v2:

- A route belongs to exactly one project and has **its own upstream**.
- The route table is keyed by `(project, prefix)`. The gateway finds the agent's project first and searches **only that project's routes**. Two projects can both have `/pay` with different upstreams, and an agent can never reach a route of another project, because those routes aren't in the table it searches.
- A company admin can publish **shared routes**, for example a company search API. A project uses one only after its project admin adds it as a loosening change.
- Upstream addresses are checked when a change is proposed **and again on every new connection**. Private, loopback, link-local (including `169.254.169.254`) and unique-local addresses are refused unless the baseline allows a specific range. The connect-time check stops a DNS name that later starts pointing inside the network (DNS rebinding).

### 5.3 The baseline

Company rules that a project can't loosen:

- money or irreversible actions after the agent read outside content → at least `NeedsApproval`;
- maximum pass lifetime (300 s);
- allowed upstream ranges;
- default WAF mode for new routes;
- refuse on error (fail closed).

The gateway combines the project's answer with the baseline using "the stricter one wins". There is no setting that lets a project turn the baseline off.

### 5.4 Approvers, blocks, rate limits

- Approver keys are stored per project. When an approval arrives, the gateway checks that the approver belongs to the same project as the held action.
- Blocks gain a `project` scope. Company-wide blocks and revocations work as today.
- A rate limit applies per project as well as per agent, so one busy project can't starve the others on a shared gateway.

### 5.5 Audit log

Today there is one hash chain per gateway. v2 gives **each project its own hash chain with its own signed checkpoints**, plus a company chain whose entries are the project checkpoint heads. That means:

- a project's export holds only its own records and still verifies on its own, so nobody needs to see another project's records to check theirs;
- the company chain still proves no project's log was rewritten.

Records gain a `project` field. That changes the record encoding, so audit records get a version number, and old logs keep verifying with the old encoding.

## 6. Data model

Rust types for the control plane (the new `projects` module), simplified:

```rust
use std::net::IpAddr;

pub type ProjectId = String; // lowercase, [a-z0-9-], 3–40 characters, never reused

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role { CompanyAdmin, Owner, ProjectAdmin, Approver, Member }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State { Requested, Active, Rejected, Archived }

pub struct Project {
    pub id: ProjectId,
    pub name: String,
    pub purpose: String,
    pub state: State,
    pub agent_prefix: String,           // "spiffe://acme/agent/finance/"; never overlaps another project
    pub max_admins: u8,                 // default 2
    pub members_see_bodies: bool,       // default false; changing it is a high-risk change
    pub release: u64,                   // the project's live release
}

pub struct Membership {
    pub project: ProjectId,
    pub principal: Principal,           // a person (verified email) or an identity-provider group
    pub roles: Vec<Role>,               // never CompanyAdmin
    pub added_by: String,
    pub added_at: u64,
}

pub enum Principal { Person(String), Group { issuer: String, id: String } }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Decision { Allow, NeedsApproval, Deny } // later = stricter

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Effect { Read, WriteReversible, WriteIrreversible, Money }

#[derive(Clone, PartialEq)]
pub struct ProjectRoute {
    pub prefix: String,
    pub methods: Vec<String>,
    pub effect: Effect,
    pub upstream: Upstream,             // per route, new in v2
    pub rule: Decision,                 // before the baseline is applied
    pub response_untrusted: bool,
    pub waf: WafMode,
    pub rate_per_agent: u32,
}

#[derive(Clone, PartialEq)]
pub enum Upstream { Addr(std::net::SocketAddr), Host { name: String, port: u16 } }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum WafMode { Off, Monitor, Enforce } // later = stricter

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Risk { Tightens, Loosens, High }

pub struct ChangeRequest {
    pub id: u64,
    pub project: ProjectId,
    pub author: String,
    pub diff: Vec<RouteChange>,
    pub risk: Risk,                     // computed, never supplied by the author
    pub state: ChangeState,             // Proposed → Approved → Watching → Enforced | Rejected | RolledBack
    pub approvals: Vec<(String, u64)>,  // who and when
}

pub enum RouteChange { Add(ProjectRoute), Remove(String), Replace { old: ProjectRoute, new: ProjectRoute } }

pub enum ChangeState { Proposed, Approved, Watching, Enforced, Rejected, RolledBack }

/// A key for automation against the management API. Never an agent's identity.
pub struct ProjectKey {
    pub id: String,                     // shown as aineb_pk_<id>_<secret>; only the SHA-256 of the secret is stored
    pub project: ProjectId,
    pub scopes: Vec<KeyScope>,          // Read, Propose; never Approve, never member changes
    pub created_by: String,
    pub expires_at: u64,                // at most 90 days
    pub secret_sha256: [u8; 32],
}

#[derive(PartialEq)]
pub enum KeyScope { Read, Propose }
```

### Risk is computed from the diff

```rust
pub fn route_risk(old: Option<&ProjectRoute>, new: Option<&ProjectRoute>, private_upstream: bool) -> Risk {
    match (old, new) {
        (Some(_), None) => Risk::Tightens, // removing a route closes it
        (None, None) => Risk::Tightens,
        (_, Some(n)) if private_upstream || matches!(n.effect, Effect::Money | Effect::WriteIrreversible) => Risk::High,
        (None, Some(_)) => Risk::Loosens, // opening something new
        (Some(o), Some(n)) => {
            if o.upstream != n.upstream {
                Risk::High
            } else if n.rule < o.rule
                || n.waf < o.waf
                || n.rate_per_agent > o.rate_per_agent
                || n.methods.iter().any(|m| !o.methods.contains(m))
                || (o.response_untrusted && !n.response_untrusted)
            {
                Risk::Loosens
            } else {
                Risk::Tightens
            }
        }
    }
}

/// A change request is as risky as its riskiest part.
pub fn change_risk(parts: impl IntoIterator<Item = Risk>) -> Risk {
    parts.into_iter().max().unwrap_or(Risk::Tightens)
}

pub fn can_apply(cr: &ChangeRequest, who: &str, roles: &[Role]) -> Result<(), &'static str> {
    let has = |r: Role| roles.contains(&r);
    match cr.risk {
        Risk::Tightens if has(Role::ProjectAdmin) || has(Role::CompanyAdmin) => Ok(()),
        Risk::Loosens if who == cr.author => Err("someone other than the author must approve a change that loosens security"),
        Risk::Loosens if has(Role::ProjectAdmin) || has(Role::CompanyAdmin) => Ok(()),
        Risk::High if who == cr.author => Err("someone other than the author must approve a high-risk change"),
        Risk::High if has(Role::CompanyAdmin) => Ok(()),
        Risk::High => Err("a company admin must approve a high-risk change"),
        _ => Err("only project admins and company admins change routes"),
    }
}
```

### The gateway's decision

```rust
pub fn decide(base: &Baseline, projects: &ProjectTable, pass: &Pass, method: &str, path: &str) -> Result<Decision, Refusal> {
    // 1. Which project? From the signed agent ID; prefixes never overlap.
    let p = projects.for_agent(&pass.agent).ok_or(Refusal::NoProject)?;
    if p.state != State::Active { return Err(Refusal::ProjectArchived); }
    // 2. Only this project's routes are searched. Another project's routes cannot match.
    let r = p.routes.find(method, path).ok_or(Refusal::NoRoute)?;
    // 3. The project's rule, then the baseline; the stricter one wins.
    let mut d = r.rule;
    if base.money_after_outside_content_needs_approval
        && matches!(r.effect, Effect::Money | Effect::WriteIrreversible)
        && pass.read_outside_content
    {
        d = d.max(Decision::NeedsApproval);
    }
    Ok(d)
}
```

## 7. Where the pieces live

```
             people (browser)                         agents
                   │                                     │  pass + signed request
                   ▼                                     ▼
            ┌─────────────┐   management API    ┌──────────────────┐
            │   console   │────────────────────▶│  aineb-projects  │  projects, people, change
            │  (UI only)  │                     │  (new, Rust)     │  requests, project keys
            └─────────────┘                     └────────┬─────────┘
                                   signed project releases │   grants with a project
                                             ┌─────────────┴──────────────┐
                                             ▼                            ▼
                                      ┌─────────────┐             ┌──────────────┐
                                      │  gateways   │             │   identity   │
                                      │ (enforce)   │             │   service    │
                                      └─────────────┘             └──────────────┘
```

- **`aineb-projects`** is a new Rust service. It holds projects, memberships, change requests and project keys in an append-only, hash-chained store, and it is the only place the risk and permission rules run on the control side. The console is a UI over it and holds no project logic.
- It publishes each enforced change as a **signed project release**. It signs with a **project release key** that the gateways trust **only for the project sections** of their configuration: a release signed with it that touches company settings, the baseline or another project is refused. Company-wide configuration still needs the existing release key (`aineb-deploy`).
- It pushes grants with a `project` to the identity service through its existing management API.

## 8. API

New management API under `/v1/projects`, served by `aineb-projects`. People call it through the console (Google or Entra sign-in). Automation calls it with a project key (`Authorization: Bearer aineb_pk_…`). Projects you are not part of return `404`, not `403`, so the API doesn't reveal which projects exist.

| Method and path | Who | What |
|---|---|---|
| `GET /v1/projects` | anyone signed in | Projects you belong to (company admins: all). |
| `POST /v1/projects` | anyone signed in | Request a project: name, purpose, agent prefix, owner, admins. |
| `POST /v1/projects/{id}/approve` | company admin | Create it on the gateways (empty and closed). |
| `POST /v1/projects/{id}/reject` | company admin | With a reason the requester sees. |
| `POST /v1/projects/{id}/archive` | owner (request), company admin | Stops all its agents, keeps its log. |
| `GET /v1/projects/{id}/members` | project roles | People and groups with their roles. |
| `POST /v1/projects/{id}/members` | owner, company admin | Add a person or group with roles; at most `max_admins` project admins. |
| `DELETE /v1/projects/{id}/members/{principal}` | owner, company admin | Remove. |
| `POST /v1/projects/{id}/owner` | owner, company admin | Transfer ownership. |
| `GET /v1/projects/{id}/routes` | project roles | The live routes and the release number. |
| `POST /v1/projects/{id}/changes` | project admin, key with `Propose` | Propose a change; the answer includes the computed risk. |
| `GET /v1/projects/{id}/changes` | project roles | Change requests and their state. |
| `POST /v1/projects/{id}/changes/{cid}/approve` | per [4.3](#43-route-and-rule-changes) | Approve (or apply, for a tightening change). |
| `POST /v1/projects/{id}/changes/{cid}/reject` | project admin, company admin | With a reason. |
| `POST /v1/projects/{id}/changes/{cid}/enforce` | project admin, company admin | From watch-only to enforce (a signed release). |
| `GET /v1/projects/{id}/releases` | project roles | The project's releases. |
| `POST /v1/projects/{id}/releases/{seq}/rollback` | project admin, company admin | Classified by risk like any change. |
| `GET /v1/projects/{id}/events` (and `/stream`) | project roles | Decisions for this project only; bodies only for roles allowed to see them. |
| `GET /v1/projects/{id}/agents`, `/people` | project roles | This project only. |
| `GET /v1/projects/{id}/approvals` | project roles | This project's inbox. |
| `POST /v1/projects/{id}/approvals/{aid}/approve` | approver of this project | With the approver's signature. |
| `POST /v1/projects/{id}/approvals/{aid}/deny` | owner, project admin, approver, company admin | With a reason. |
| `POST /v1/projects/{id}/blocks`, `DELETE …` | owner, project admin, company admin | Block an agent or person in this project. |
| `GET /v1/projects/{id}/audit/export` | owner, project admin, company admin | The project's own chain and checkpoints. |
| `POST /v1/projects/{id}/keys` | owner, project admin, company admin | Create a key: scopes `read`/`propose`, expiry ≤ 90 days. Shown once. |
| `DELETE /v1/projects/{id}/keys/{kid}` | owner, project admin, company admin | Revoke a key. |
| `GET /v1/baseline`, `PUT /v1/baseline` | everyone reads; company admin writes (signed release) | The company rules. |

Every call is written to the project's audit chain: who, what, the result, and never secrets or signatures.

## 9. Tests that prove isolation

All of these run on the `v2` branch before any merge. Two projects, **finance** and **support**, are used throughout.

**Unit and property tests (Rust)**

1. The permission matrix in section 3 is a table in code. A property test runs every (role, action, own project / other project) combination and checks the result against it.
2. `route_risk`: every field change is classified. Any change that makes a decision less strict is never `Tightens`.
3. `can_apply`: the author can never approve their own loosening or high-risk change. A project admin can never approve a high-risk change.
4. Agent prefixes: overlapping prefixes are refused, including tricks such as a trailing `/`, case and percent-encoding.
5. Upstream check: `127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped IPv6 and decimal or octal IP spellings are all refused by default.

**Gateway integration tests (real gateway, Redis, revocation authority)**

| # | Attempt | Expected |
|---|---|---|
| 6 | finance agent calls a route that only support has | `404 no_route`; support's upstream gets nothing |
| 7 | both projects have `/pay`; each agent's request reaches its own upstream | finance → finance upstream, support → support upstream |
| 8 | agent ID under no project prefix | `NoProject`, refused |
| 9 | a support approver signs approval of a finance held payment | refused; the payment stays held |
| 10 | a finance project block of person P | P's finance agents refused; P's support agents still served |
| 11 | a release signed with the project release key that touches support's routes, finance's and the baseline | refused as a whole |
| 12 | a project rule `Allow` on a money route after outside content | still `NeedsApproval` (baseline wins) |
| 13 | route to a hostname that resolves to a public IP at save time and `169.254.169.254` later | refused at connect time |
| 14 | finance's audit export | contains no support records and verifies on its own; the company chain verifies too |
| 15 | archive finance | every finance agent refused within the kill-switch time; support unaffected |

**API and console tests**

| # | Attempt | Expected |
|---|---|---|
| 16 | a finance member reads support's events, agents, approvals, audit and keys by ID | `404` for all |
| 17 | a finance member reads a request body | not present unless the owner allowed it |
| 18 | a finance project key used on support | `404`; on a member change or approval: `403` |
| 19 | the third project admin added | refused (`max_admins`) |
| 20 | the author approves their own loosening change | refused |
| 21 | a project admin approves a high-risk change | refused |
| 22 | console end-to-end in a real browser (Playwright): request → approve → add people → propose → second admin approves → watch-only → enforce → rollback | each screen shows only the signed-in person's projects |

**In production:** the attack runner gets a cross-project round. A canary agent in one project tries every route, approval and block of a second canary project. Any success raises an alert.
*As built (M6):* `cross_project` in the attack runner's config: routes both ways, a path no project has, and an approval signed by the other project's approver for the canary's held request (XP1 to XP4). Blocks are an administrator action, not something an agent can attempt, so they are covered by the service tests (test 16) instead.

## 10. Console screens

| Screen | Who sees it | What's on it |
|---|---|---|
| **Project switcher** (top bar) | everyone | Your projects. Company admins also get "All projects". The choice is kept in the address (`#/p/finance/live`) so links keep their project. |
| **Projects** | everyone | Your projects, plus **Request a project** (the form in 4.1). |
| **Project requests** | company admin | Waiting requests with the checks from 4.1, and Approve / Reject with a reason. |
| **Project overview** | project roles | Today's Overview, scoped to the project. |
| **Live, Agents, People, Approvals, Audit** | project roles | Today's screens, scoped. Bodies are hidden for members unless allowed. |
| **Routes and rules** | project roles (edit: project admins) | Live routes; **Propose a change** with a side-by-side diff and the computed risk badge; change requests with who must approve; watch-only counts; Enforce; Rollback. |
| **People** (settings) | owner, company admin | Members, approvers and admins (shows "2 of 2 admins"); add by email or group. |
| **Keys** | owner, project admin | Create (shown once), expiry, scopes, last used, revoke. |
| **Baseline** | everyone reads, company admin edits | The company rules a project can't loosen. |

Phones: the switcher and every new screen follow the rules from the phone fixes on the `mobile-and-login` branch. The top bar stays within the screen width, and long names truncate instead of widening the page.

## 11. Existing deployments

- On upgrade, everything in today's `gateway.json` stays as it is and acts as the **default** project: the gateway-wide routes, upstream and approvers serve every agent that belongs to no project, exactly as before. Company admins keep managing it with signed releases (`aineb-deploy`), as today.
  - *As built (M6):* `default` is not a record in `aineb-projects` with an empty prefix. An empty prefix would overlap every other project, and the identity service would start checking membership for every existing agent. Instead, agents in no project use the gateway's own configuration (`refuse_unassigned: false`, the default), and the identity service keeps using today's grants for them (`projects.require: false` during an upgrade).
- Today's administrators become company admins (`company_admins` in `aineb-projects`); today's viewers keep their console role.
- Until a second project exists, nothing changes for agents or for the people using the console. Test: `aineb/tests/v2_upgrade.rs` runs the same requests against a v1 configuration with and without projects and gets the same answers, and the same audit records.
- Passes, the token format and the revocation authority are unchanged in phase 1.

## 12. Milestones on `v2`

| # | What | Done when |
|---|---|---|
| M1 | `projects` module and `aineb-projects` service: data model, store, permission matrix, risk, API (section 8) | Tests 1–5, 16 and 18–21 pass. **Done** (`aineb/docs/projects-service.md`) |
| M2 | Gateway: project table, per-route upstreams, connect-time address check, baseline, project-scoped approvers, blocks, rate limits, project release key; project events with bodies hidden from members | Tests 6–13, 15 and 17 pass. **Done** (gateway: tests 6–13, 15; `aineb-projects` signs and pushes bundles and serves project views: test 17) |
| M3 | Audit per-project chains and the company chain | Test 14 passes; old logs still verify. **Done**: one log file per project (`<audit_dir>/projects/<id>/`), verified on its own, continuing across restarts; project checkpoints in the gateway's log |
| M4 | Identity service grants with a project; platform agent mapping | Passes are only issued inside a person's projects. **Done**: `aineb-projects` signs a project table (projects, prefixes, members) with the project release key and pushes it to the identity service, which issues a pass for a project's agent only to a member; project grants by verified e-mail or group, managed from the console's Access tab; platform agents name their project, and project routes admit platform tiers. Tests: `v2_project_grants` 18/18, `v2_platform_projects` 8/8 |
| M5 | Console screens (section 10) | Test 22 passes, desktop and phone. **Done**: the Projects screen and switcher (`console/src/screens/Projects.tsx`), project-only sign-in, `console/e2e/e2e-projects.cjs` 24/24 |
| M6 | Upgrade path (section 11) and the attack runner's cross-project round | An upgraded trial behaves exactly as before. **Done**: `v2_upgrade` 7/7 (same answers and audit with and without projects; a second project changes nothing for existing agents; the cross-project round refuses routes both ways and another project's approval, and reports a broken setup as an error) |
| M7 | Google Cloud lab: two projects across two gateways, a soak with faults, the cross-project attack round running | All tests pass on the lab; results committed; merge `v2` into `main`. **Done**: `v2_projects_lab` 54/54 on three VMs in two zones (`aineb/docs/UPDATE_v2_projects_lab.md`): the change flow and identity through the real APIs, held payments, 7,972 cross-project attempts and 506 attack rounds with no allow, and ten faults (gateway SIGKILL, projects service cut off or killed, identity service killed, delay and loss, member removed) with no error in the data plane from the control-plane faults. Finding: an approval is single-use per gateway process (recorded, not fixed) |

## 13. Open questions for Khan

1. **Name:** "project" or "workspace"? (This doc says project.)
2. **Agent ID convention:** require `spiffe://<company>/agent/<project>/…`, or let each project pick any non-overlapping prefix?
3. **Admin limit:** keep two as a fixed limit, or a company setting with two as the default?
4. **Owner as admin:** may the owner also be one of the two project admins? (This doc says yes.)
5. **Shared routes:** needed in v2, or later?
6. **Explicit `project` claim in passes:** plan the token version change now, or keep prefixes until a customer needs more?
