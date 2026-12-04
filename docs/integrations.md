# Integrations

A workspace's compliance programme usually already lives in a dedicated tool.
Integrations read that programme and republish the part of it the workspace
chooses, so the trust center can be true without anyone retyping it.

Vanta is the first compliance provider. Slack is the first notification
provider: it reads nothing, and posts the VEX approval queue and vulnerability
news to the channels a workspace picks (see [Slack](#slack)). This page is the
operator reference: how each provider is connected, what each connection
writes, and what to check when it stops.

## What a connection does

A connection is read-only. sbomify never writes back to the provider.

Each framework the provider tracks becomes a `controls.ControlCatalog` with
`source` set to the provider key, its controls become `controls.Control` rows,
and each control's state becomes a workspace-scope `controls.ControlStatus`.
Nothing downstream knows a provider exists: the trust center, the product
pages and the scoring in `controls.services.status_service` treat a synced
framework exactly like one somebody activated by hand.

Four consequences worth knowing:

- **Tracking a framework and publishing it are two flags.** `is_active` means
  the workspace tracks the framework: it appears in settings, and plugin
  assessments may promote its controls. `is_published` means it appears on the
  public trust center, and it defaults to off. They used to be one flag, which
  would have meant every workspace already tracking SOC 2 internally started
  publishing a compliance score to its customers the moment the trust center
  learned to render one.
- **A synced framework arrives active but unpublished.** Connecting reads data.
  Putting a framework on a page the workspace's customers read is a second,
  deliberate act, the same way `product:set_visibility` sits above the tier
  that creates products. Settings → Integrations is where someone chooses.
- **Nothing else writes into a synced catalogue.** `controls.INTEGRATION_SOURCES`
  names the sources an external system owns, and `automation_service` skips
  them: promoting one of their controls from a plugin result would overwrite
  the answer the workspace's own compliance tool gave, and be undone by the
  next sync a few hours later. The SOC 2 codes in `PLUGIN_CONTROL_MAP` are
  exactly the ones a synced SOC 2 catalogue uses, so this is not hypothetical.
- **Product-scope statuses are never touched.** The provider describes the
  organisation, so a status somebody set on one product stays theirs.

## Connecting Vanta

Vanta needs nothing registered on the deployment. Each workspace connects with
an application it creates in its own Vanta account, because that is the only
way Vanta grants read access to frameworks and controls:

- The read scope, `vanta-api.all:read`, belongs to **Manage Vanta**
  applications. Those use the `client_credentials` grant, and a token only
  reaches the tenant that created the application.
- A partner app on Vanta's consent screen (the **Build Integrations**, public
  type) only gets connector scopes. Those push an app's own resources into
  Vanta and cannot read a control, so there is no "Connect with Vanta" button
  that would work here.

What a workspace admin does. The Integrations tab walks through the same steps,
with links to the Developer Console for each region:

1. In Vanta, open Settings, then Developer Console. This needs the Vanta Admin
   role. The console is on the account's regional app host:
   `app.vanta.com`, `app.eu.vanta.com` or `app.aus.vanta.com`, each at
   `/settings/developer-console`.
2. Click **Create** and choose **Manage Vanta** as the application type. Not
   **Build Integrations**: see below.
3. Under **Access level**, choose **Read**. sbomify only reads, so it does
   not need **Read and write**, and a read-only application cannot change the
   Vanta account even if its secret leaks.
4. Name it something recognisable, such as "sbomify Trust Center".
5. Click **Generate client secret**. Vanta shows the secret once.
6. In sbomify, open Settings, then Integrations, and paste the client ID
   (`vci_...`) and secret (`vcs_...`) into the Vanta section.

sbomify mints a token straight away, so a mistyped secret or an application of
the wrong type is turned away on the form instead of failing the first sync.
The wrong type is the usual mistake: a **Build Integrations** application has a
client ID and secret of the same shape, and Vanta accepts them, but refuses
`vanta-api.all:read` with `invalid_scope`. sbomify reports that one separately,
beside the form, and asks for a Manage Vanta application instead.
The client ID and secret are stored on the connection, never rendered back,
and used to mint a new token whenever the last one runs out (Vanta tokens last
an hour, and there is no refresh token in this grant).

### When connecting fails

| What the form says | What happened | Fix |
| --- | --- | --- |
| "...the application cannot read controls. It is probably a Build Integrations application." | The application is the wrong type. Vanta accepts its credentials but refuses `vanta-api.all:read` with `invalid_scope`. | Create a new application of type Manage Vanta. The type cannot be changed afterwards. |
| "Vanta did not accept that client ID and secret." | A typo, a secret that was rotated, or an application that was deleted. | Copy both values again, or generate a new secret. |
| "Vanta is not answering." | Vanta's token endpoint is down or rate limiting. | Try again in a minute. Nothing was saved. |

A connection that worked and later shows **Needs reconnecting** has had its
application deleted or its secret rotated in Vanta. Paste new credentials into
the same form; the synced frameworks are kept.

Vanta keeps **one active token per application**. Minting a new one revokes
the previous one, so the application should be used for sbomify only: a
script sharing it would knock sbomify's token out, and the other way round.

The deployment settings, both with defaults that suit every Vanta region
(the API host serves US, EU and AU accounts):

| Variable | Default | What it is |
| --- | --- | --- |
| `VANTA_OAUTH_TOKEN_URL` | `https://api.vanta.com/oauth/token` | Where tokens are minted |
| `VANTA_API_BASE_URL` | `https://api.vanta.com` | Where the read calls go |

Vanta Gov accounts live on `api.vanta-gov.com`, so a deployment serving them
overrides both.

## Syncing

`integrations.cron.periodic_integration_sync` runs every six hours and queues
any connection that has not synced inside that window. Compliance state moves
in days, so this is well inside what a trust center needs and well outside
anything a provider would call chatty. Admins can also queue one from the
Integrations tab.

A sync is never run in the request cycle. Vanta exposes a control's status only
on the single-control endpoint, so a framework costs one request per control;
control details are cached across frameworks within a run, because the same
control is usually mapped into several of them.

### Status mapping

| Vanta | sbomify |
| --- | --- |
| `COMPLETED` | `compliant` |
| `IN_PROGRESS` | `partial` |
| `NOT_STARTED` | `not_implemented` |
| `NO_EVIDENCE_MAPPED` | `not_implemented` |
| anything else | `not_implemented` |

Nothing maps to `not_applicable`. Vanta expresses "does not apply" by leaving
the control out of the framework, so a control that reaches the mapper applies
by definition, and inventing an N/A would quietly remove it from the
denominator of a published score.

### Linking to the workspace's own framework

A synced framework is a separate catalogue from the built-in one, so a
workspace that tracks SOC 2 by hand and connects Vanta has two SOC 2
frameworks. The sync links them.

Vanta maps its controls onto a framework's requirements, and
`GET /v1/frameworks/{id}?includeRequirements=true&requirementsScope=MY_PROGRAM`
returns that mapping: each requirement's code (`CC6.1`, `A.5.15`, `AC-2`) with
the ids of the Vanta controls that cover it. Those codes are the `control_id`
of the built-in catalogues. If `shorthand` is empty, the requirement `id` is
used instead. Whitespace in codes is ignored, so `CC 1.1` matches `CC1.1`.
Each run, for each synced framework:

1. **Find the target.** The target is the workspace catalogue, built-in or
   imported, whose control codes match the most requirement codes. It needs
   at least three matches and at least half of the requirements; short codes
   like `1.1` collide between unrelated frameworks, but a majority does not.
   Framework names are not compared. ISO 27001 Annex A codes match with or
   without the `A.` prefix. An exact code match takes precedence over a
   prefix variant when the catalogue contains both forms.
2. **Write the links.** There is one `controls.ControlMapping` per pair of a
   Vanta control and the built-in control it covers, with relation `related`
   and the note "Mapped in Vanta". Sync-owned links are replaced on every
   run. Ownership is stored separately from the note, so mappings made by
   hand through the API are never touched, regardless of their note.
3. **Keep the last good links** when the framework detail cannot be read, or
   its requirements carry no codes. That is a shape problem, not an
   instruction to unlink.

Linking records the relationship only. **No status is written into the
built-in catalogue**, so a hand-kept SOC 2 does not silently change because
Vanta says otherwise. The Integrations tab shows which framework each synced
one is linked to, and how many of its controls. Mappings are also returned by
`GET /api/v1/controls/controls/{control_id}/mappings/`.

It costs one extra request per framework per sync.

## When something goes wrong

The Integrations tab shows the last sync and its error. Two states are
different on purpose:

- **Failed** is a bad day at the provider. The next scheduled run tries again,
  and nothing about the connection has changed.
- **Needs reconnecting** means the stored credential was rejected: Slack's
  token, or the client ID and secret of a workspace's Vanta application (it
  was deleted, or its secret was rotated). No retry can fix that, so the
  scheduler skips the connection entirely and someone has to connect again.

Two more states come from the worker rather than the provider:

- **Sync has not started** means a sync was queued more than 10 minutes ago
  and no worker claimed it. Nothing is consuming the `integrations` queue:
  check that the worker is running and on the same release as the web pods.
- **Last sync stopped** means a running sync wrote no heartbeat for 10
  minutes. A run writes one at least every minute, so the worker died under
  it, usually because a deploy restarted it. Sync now can start a new run
  straight away; it does not wait out the 30-minute lease.

Which one you get is decided by what the provider actually said, and the line
matters: a connection wrongly marked as needing a reconnect is skipped by the
scheduler forever, so one timeout would end syncing until a human noticed. A
**4xx at the token endpoint is the provider refusing the grant** and is
terminal (`ProviderAuthError`). **Everything else is transient**
(`ProviderUnavailable`): 5xx, timeouts, DNS failures, an unreadable body.

Vanta's grant has no refresh token. When the hour-long access token runs out,
`access_token` mints a new one from the stored client ID and secret. Minting
twice at once is still worse than a wasted request: Vanta keeps one active
token per application, so the second mint revokes the token the first caller
is using, and its next read fails mid-sync. `access_token` takes a row lock
before minting and re-reads under it, so a "Sync now" landing on top of the
scheduled run waits and then finds the token already fresh. The new token is
saved before it is used, so a process that dies mid-sync leaves the workspace
connected.

`run_sync` reads a 401 or 403 partway through a Vanta sync as a replaced token.
The workspace's application minted it, so something else has since minted
another from the same application, which is why that application should serve
sbomify only. `run_sync` records the run as failed and forgets the token's
expiry, and the next sync mints a fresh one. If the application is gone, Vanta
refuses that mint at the token endpoint and the connection moves to **Needs
reconnecting**.

### Nothing empty is treated as an instruction

The client is deliberately tolerant of a response it cannot parse, which means
"this framework has no controls" and "a shape we did not recognise" arrive as
the same empty list. Pruning against that would delete a whole framework and
record the run as a success, so a sync only removes controls when the framework
actually returned some, and only retires catalogues when the account returned
at least one framework. Running past the pagination ceiling fails the sync
rather than returning a partial list for the same reason.

## Disconnecting

Disconnecting deletes the credential and takes every framework the provider
published off the trust center. The synced frameworks and their controls are
kept, so reconnecting is not a re-import, but nothing stays public: a trust
center must not go on claiming a control is met from a source nobody is reading
any more.

A provider whose credential never expires is also asked to revoke it, through
`ProviderSpec.revoke_path`. Slack's bot token is one: deleting our copy would
leave it working in Slack. The revoke runs after the row is deleted, and only
for the credential that transaction deleted, because a reinstall can hand back
the same token. It is skipped while another connection still holds that token:
two sbomify workspaces that install the app into one Slack workspace share it.
The disconnect stands whatever Slack answers. If Slack cannot
be reached, the failure is logged and the toast tells the user to remove the
app in Slack.

## Slack

Slack is the first provider sbomify writes to rather than reads from. A
workspace installs the sbomify app into its Slack workspace, then picks a
channel for each kind of message on the Integrations tab. Each message can go
to a different channel, or be turned off.

| Message | When it is posted |
| --- | --- |
| VEX approval queue | Each time a VEX ruling is submitted for approval |
| Daily vulnerability digest | Every day at 08:00 UTC: open totals by severity, known exploited, past fix-by date, what opened and closed in the last 24 hours, rulings waiting, and the top five priorities |
| New vulnerabilities | When a scan finds a vulnerability a component did not have before, at or above the severity the route asks for (high and above by default) |

"New" is decided by `plugins.lifecycle.record_run`, the one place that knows a
vulnerability is new to a component rather than new to a scan: a rescan, a
second scanner or a fresh SBOM of the same component reports it again and
opens nothing. A new vulnerability a published VEX already covers is not
posted.

### Setting up the Slack app

1. Create an app at <https://api.slack.com/apps> and add the bot token scopes
   `chat:write`, `chat:write.public`, `channels:read` and `groups:read`.
2. Add the redirect URL:

   ```text
   https://<your-host>/integrations/oauth/slack/callback
   ```

3. Turn on public distribution if workspaces other than your own will connect.
4. Set the credentials:

   | Variable | Default | What it is |
   | --- | --- | --- |
   | `SLACK_CLIENT_ID` | empty | The app's client id |
   | `SLACK_CLIENT_SECRET` | empty | The app's client secret |
   | `SLACK_OAUTH_AUTHORIZE_URL` | `https://slack.com/oauth/v2/authorize` | Where the customer consents |
   | `SLACK_OAUTH_TOKEN_URL` | `https://slack.com/api/oauth.v2.access` | Where codes are exchanged |
   | `SLACK_API_BASE_URL` | `https://slack.com/api` | Where the Web API calls go |

`chat:write.public` lets the bot post to any public channel without being
invited. A private channel is only listed once the app has been invited to it.

Reconnecting to the same Slack workspace keeps every channel choice.
Reconnecting to a different one clears them, because a channel id only names a
channel in the Slack workspace that issued it.

Leave token rotation off in the app's OAuth settings. sbomify keeps the bot
token Slack issues and never refreshes it, so a rotating token stops working
after 12 hours and the connection then needs reconnecting.

### How delivery behaves

Messages are posted by dramatiq tasks queued after the change that caused them
commits, so a Slack outage delays a message and never fails a scan or a
submission. Slack answers almost every call with a 200 and reports failure in
the body, so the client sorts errors by what Slack said:

- **A dead token** (`invalid_auth`, `token_revoked`, `account_inactive`,
  `missing_scope`) marks the connection as needing a reconnect.
- **A refused channel** (`channel_not_found`, `not_in_channel`, `is_archived`)
  is recorded on that message's row, and every other message keeps working.
- **Anything else** (rate limits, 5xx, timeouts) is retried by dramatiq.

Bot tokens do not expire, so a Slack connection has no refresh and nothing to
sync, and the scheduler never queues one.

## Adding a provider

1. A `ProviderSpec` in `sbomify/apps/integrations/providers/`, added to
   `PROVIDERS`.
2. For a compliance provider, a `sync(integration) -> ServiceResult[dict]`
   function named by the spec's `sync_path`, and a `ControlCatalog.Source`
   member whose value is the provider key, so a disconnect can find what it
   published.
3. For a notification provider, `kind="notifications"` on the spec. The routes,
   the tasks and the tab are shared, but the client is Slack's today, so a
   second one needs `services.notifications` to pick a client by provider.

The OAuth module, the views and the templates are provider-agnostic. Where a
provider departs from the OAuth spec (Slack's form-encoded token endpoint,
comma-separated scopes, tokens that never expire) it says so on its spec.
