# Audit log

Every workspace on the Enterprise plan (and every workspace on a deployment with
billing switched off) keeps an append-only record of what its members, the AI
agents acting for them, and its CI pipelines did. Owners and admins read it under
**Settings > Audit log**, export it as CSV or JSON Lines, and choose how long it
is kept. The design decisions are in [ADR-010](ADR/0010-append-only-audit-log.md).

## What is recorded

| Source | Actions | Example |
| --- | --- | --- |
| A change to a tracked model | `<target>.created`, `<target>.updated`, `<target>.deleted` | `product.updated` with `{"changes": {"name": {"from": "A", "to": "B"}}}` |
| Signing in and out | `auth.signed_in`, `auth.signed_out` | one event in each workspace the person is an internal member of |
| An MCP tool call, read or write | `agent.tool_call` | `{"tool": "create_contact_profile", "writes": true}` |
| Exporting the log | `audit_log.exported` | the format and the filters used |
| Work on the CRA record of a product | `cra.scope_screening.write`, `cra.assessment.*`, `cra.finding.update`, `cra.evidence.added`, `cra.document.generated`, `cra.declaration.signed`, `cra.export.*`, `cra.report.*` | `cra.finding.update` with `{"control_id": "…", "changes": {"status": {"from": "unanswered", "to": "satisfied"}}, "changed": ["notes"]}` |
| Importing control mappings in bulk | `control_mapping.imported` | how many were added |
| A provider that refuses a connection made on the Integrations tab | `integration.connect` | outcome `failure`, with the provider as the target |
| Any other state-changing request | `request.post`, `request.put`, `request.patch`, `request.delete` | the route, the status, and the `*_action` field of the settings form submitted |

The tracked models are listed in `TRACKED` in `sbomify/apps/audit/signals.py`:
the workspace itself, members, invitations, parties, API tokens, products,
components, the links between them, artifacts, documents, a product's VEX
rules, releases, the supersession links between releases, trusted publishers,
advisories, integrations, control catalogs, control statuses, their evidence and
the mappings between controls. An update is recorded only when a watched field changes, so
housekeeping writes such as a token's last-used time are not. Fields whose value
is a secret or long free text (an integration's credentials, a product's
description, the reason given for a supersession, the notes on a control) are
recorded by name only. The `cra.*` events do the same for notes, justifications
and anything that names a person, such as the authorised representative. They are
listed in `sbomify/apps/compliance/audit.py`.

### Release lifecycle

| Action | When | Example `metadata` |
| --- | --- | --- |
| `release.updated` | A release is withdrawn, archived or reactivated | `{"changes": {"withdrawn_at": {"from": null, "to": "2026-12-09T10:00:00+00:00"}, "withdrawn_reason": {"from": "", "to": "compromised"}}}` |
| `release.updated` | A successor on the same line takes over, or is removed again | `{"changes": {"superseded_at": {"from": null, "to": "2026-12-09T10:00:00+00:00"}}}` |
| `release.updated` | The release's own end of support or end of life is declared | `{"changes": {"end_of_life": {"from": null, "to": "2027-06-30"}}}` |
| `release.updated` | The plan's limit on active releases archives a release. The actor is `system` | `{"changes": {"archived_at": {"from": null, "to": "…"}}, "reason": "plan_limit", "limit": 48, "active": 49}` |
| `release_supersession.created` | Someone names a release's successor: on the new release, in its edit dialog, or as a `supersededBy` CLE event | `{"fields": {"from_release_id": "…", "to_release_id": "…", "successor_label": "1.0.1", "drop_in": true, "effective": "…"}}` |
| `release_supersession.updated` | The link is removed (`withdrawn_at`), its date moves with the successor's release date (`effective`), or a successor named before it existed is created (`to_release_id`) | `{"changes": {"withdrawn_at": {"from": null, "to": "…"}}}` |

A successor outside sbomify, or in another product, has no `to_release_id`: the
link names it by `successor_label` alone.

sbomify does not infer supersession. Each link names the person who declared
it, or the owner of the token that did, and sbomify refuses a link with no one
behind it. A scheduled job can retire a release when a date passes or a product
reaches end of life, but it cannot link two releases. The log skips that job's
changes, as it skips all background work.

The log does not repeat a product's dates on each release that inherits them.
The product's `product.updated` event holds them.

A request that changes state and records nothing more specific, or that
fails, becomes a `request.*` event. It is filed under the workspace its URL or
workspace-bound token names, and only when the person is a member of that
workspace: an outsider cannot write into another workspace's log. A new endpoint is therefore covered before anyone adds it to
`TRACKED`. Refusals (401 and 403) are recorded with outcome `denied`, other
errors with `failure`, and so is a form that answers with an error message.
Request bodies are never recorded.

Reads are not recorded, except through MCP, where every tool call is: an
agent's reads are part of what it did on someone's behalf.

Changes made outside a request or a tool call (background tasks, migrations,
management commands) are not user activity and are not recorded.
The exception is a change sbomify makes on its own account, such as the plan
limit archiving a release. It is recorded with the actor type `system`, whether
or not a person's request set it off.

## Each event

| Field | Meaning |
| --- | --- |
| `event_id` | A UUID, stable across exports |
| `occurred_at` | Set by the database clock on insert |
| `action`, `outcome` | What happened, and `success`, `failure` or `denied` |
| `actor.type` | `user`, `agent` (MCP, or a REST call with an AI agent token), `bot` (OIDC trusted publishing) or `system` (sbomify itself, with no person behind it) |
| `actor.user_id`, `actor.label`, `actor.role` | The person, or the person an agent acts for, as they were at the time |
| `channel` | `web`, `api`, `mcp` or `ci`. A `system` event takes the channel of the request that set it off, and `web` when no request did |
| `credential.kind`, `credential.id` | `session`, `pat`, `oauth` or `oidc`, and the token id. Never the token itself |
| `target.type`, `target.id`, `target.label` | What it was done to, with its name at the time |
| `request` | Request id, client IP, user agent, method, path and status |
| `metadata` | Field changes and anything specific to the action |
| `chain.seq`, `chain.prev_hash`, `chain.entry_hash` | The event's place in the workspace's hash chain |

The actor and target are copies, not foreign keys, so an event still reads
correctly after its subject is renamed or deleted, and deleting a person or a
workspace does not delete the record of what they did.

## Immutability

The guarantees are enforced by PostgreSQL triggers on `audit_events`, installed
by `sbomify/apps/audit/db.py`, so they hold for every path to the table,
including raw SQL:

- `UPDATE` and `TRUNCATE` are refused.
- `DELETE` is refused for any event still inside its workspace's retention
  window.
- On insert, the database stamps `occurred_at` and links the event into a
  per-workspace SHA-256 hash chain. An application cannot backdate an event.

The table owner can still disable triggers. Run the application as a role that
does not own the table to close that. Whether or not you do, the hash chain
makes an edited or removed event detectable:

```python
from sbomify.apps.audit.db import verify_chain

report = verify_chain(workspace_id)
report.ok, report.broken  # chain_seq of every entry that does not verify
```

Each workspace's chain head is kept in `audit_chain_heads`: the newest entry
ever sealed, and how far retention has deleted. The head only moves forward and
cannot be deleted, so `verify_chain` also reports newest entries that were
removed, and old entries removed while still inside retention. A gap that
retention made is not reported. Sequence numbers never restart, even after
every event of a workspace has expired.

`verify_audit_chains` checks every workspace on Sundays at 04:00 UTC and logs
an `audit_chain_broken` error for each one that does not verify. Alert on that
line.

Each row records the hash format it was sealed with (`hash_version`). Changing
what the hash covers means adding `audit_events_canonical_v2`, never editing v1.

## Retention

Each workspace keeps events for `audit_log_retention_days`, 365 by default,
between 30 and 3650. The bounds are a database check constraint, so no path can
set a window short enough to erase the change that set it. Only the workspace
owner can change retention: the purge applies a shortened window at once, so an
admin could otherwise erase the history of their own actions. Changing retention
is itself recorded as `workspace.updated`, and a refused attempt is recorded too,
with the outcome `denied`.

An event holds the email address, IP address and user agent of the person who
acted. It cannot be edited, so they stay in it until its retention ends.

`purge_expired_audit_events` runs daily at 03:30 UTC and deletes exactly what
the delete trigger allows. Events of a deleted workspace are kept for the
default 365 days.

## API

Served on v1 and v2 at the same paths under `/api/v1/audit/` and `/api/v2/audit/`. Session or personal access token; the caller must be an
owner or admin, and a scoped token needs `audit_log:read`. Changing retention
needs the owner and, for a scoped token, `audit_log:manage`. A workspace without the audit log answers `402`.

```text
GET /api/v2/audit/{workspace_key}/events?action=product&outcome=denied&since=2026-01-01T00:00:00Z&limit=50
GET /api/v2/audit/{workspace_key}/events?cursor=<next_cursor>
GET /api/v2/audit/{workspace_key}/events/export?format=csv
GET /api/v2/audit/{workspace_key}/events/export?format=jsonl
GET /api/v2/audit/{workspace_key}/retention
PUT /api/v2/audit/{workspace_key}/retention   {"retention_days": 730}
```

Filters: `action` (exact, or a prefix such as `product`), `actor` (a user id or
part of an email), `target_type`, `target_id`, `outcome`, `since`, `until`,
`search`. Lists are newest first; pass `next_cursor` back as `cursor` for the
next page. One export holds at most 100,000 events; narrow the dates for more.
JSON Lines is one event per line, in the same shape as the list endpoint, for
SIEM collectors.

## Adding to it

- A new model people change in a workspace: add a `Tracked` entry. Put fields
  whose value is safe to show in `fields` and secrets or long text in
  `redacted`.
- A tracked row written with `QuerySet.update()` or `bulk_update()` sends no
  signals, so nothing is recorded. Pass each row to
  `sbomify.apps.audit.signals.record_update(row, before)`, with `before` the
  stored values of the fields the write set, or write it with `save()`.
  When sbomify made the change on its own account, pass
  `system={"reason": ...}` too: the event names `system` as the actor and adds
  that detail to its metadata.
- A notable event that is not a model change: call
  `sbomify.apps.audit.recorder.record(action, workspace=..., target=...)`.
- Never write to `audit_events` any other way, and never add a migration that
  updates or deletes its rows. The database will refuse.
