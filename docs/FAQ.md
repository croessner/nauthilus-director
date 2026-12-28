# Frequently Asked Questions

This FAQ answers operator-facing questions that combine multiple runtime
controls. It is intentionally practical: commands mutate only runtime state
unless the text explicitly calls out an external system.

## Table of Contents

- [What should I check first when a Director instance looks wrong?](#what-should-i-check-first-when-a-director-instance-looks-wrong)
- [Where are the production deployment and security runbooks?](#where-are-the-production-deployment-and-security-runbooks)
- [How do I migrate Director-to-Nauthilus caller auth from Basic Auth to OIDC?](#how-do-i-migrate-director-to-nauthilus-caller-auth-from-basic-auth-to-oidc)
- [Why is pprof unavailable or forbidden?](#why-is-pprof-unavailable-or-forbidden)
- [What should I do when reload is rejected?](#what-should-i-do-when-reload-is-rejected)
- [How do I explain why a user would route to a shard or backend?](#how-do-i-explain-why-a-user-would-route-to-a-shard-or-backend)
- [How do I move a user from one shard to another?](#how-do-i-move-a-user-from-one-shard-to-another)
- [When do I add a backend pin during a migration?](#when-do-i-add-a-backend-pin-during-a-migration)
- [What does each user migration command do?](#what-does-each-user-migration-command-do)
- [What is the migration-safe order for holders and affinity clear?](#what-is-the-migration-safe-order-for-holders-and-affinity-clear)
- [Which move strategy should I use?](#which-move-strategy-should-i-use)
- [What if the hold expires before the migration is complete?](#what-if-the-hold-expires-before-the-migration-is-complete)
- [How do I test a new backend before general traffic reaches it?](#how-do-i-test-a-new-backend-before-general-traffic-reaches-it)
- [How do I take one backend out for planned maintenance?](#how-do-i-take-one-backend-out-for-planned-maintenance)
- [How do I drain a frontend listener during a deploy?](#how-do-i-drain-a-frontend-listener-during-a-deploy)
- [How do I close one bad connection without kicking the whole user?](#how-do-i-close-one-bad-connection-without-kicking-the-whole-user)
- [How do I list runtime state without accidentally walking everything?](#how-do-i-list-runtime-state-without-accidentally-walking-everything)
- [How do I inspect configuration without leaking secrets?](#how-do-i-inspect-configuration-without-leaking-secrets)
- [How do I clean up stale runtime state after a shard-tag rename or controlled migration?](#how-do-i-clean-up-stale-runtime-state-after-a-shard-tag-rename-or-controlled-migration)
- [How do I clean up after an interrupted operator workflow?](#how-do-i-clean-up-after-an-interrupted-operator-workflow)
- [How does JMAP proxying work, and why is there no default JMAP listener?](#how-does-jmap-proxying-work-and-why-is-there-no-default-jmap-listener)

## What should I check first when a Director instance looks wrong?

Start with the addressed control API and the runtime summary. These commands are
cheap and do not enumerate every runtime object:

```bash
CTL='nauthilus-directorctl --address http://director-control:9090'

$CTL status
$CTL runtime summary
$CTL backends list
$CTL listeners list
```

Use `status` to distinguish process health and readiness from routing state.
Use `runtime summary` for repairable aggregate session and repair counters. It
is not routing authority. Then narrow the question to a backend, listener, user
or session:

```bash
$CTL backends show mailstore-a-imap
$CTL listeners show imap
$CTL users show alice@example.org
$CTL users sessions alice@example.org
```

## Where are the production deployment and security runbooks?

The operations index is `docs/operations/README.md`. Start with:

- `docs/operations/production-deployment.md` for binaries, Docker, systemd and
  production artifact validation.
- `docs/operations/security.md` for control-plane authentication, protected
  config and pprof risk.
- `docs/operations/oidc-nauthilus.md` for Nauthilus OIDC caller auth and
  migration from Basic Auth.
- `docs/operations/reload-upgrade.md` for safe reload, graceful shutdown and
  upgrade flow.
- `docs/operations/failure-modes.md` and
  `docs/operations/migration-workflows.md` for incident and migration
  runbooks.

The manpages remain the command reference. Operations docs explain how to
combine commands safely.

## How do I migrate Director-to-Nauthilus caller auth from Basic Auth to OIDC?

Use Nauthilus-issued client-credentials tokens for production authority caller
auth. Register a Director OIDC client in Nauthilus, mount the client secret or
private key as a file, configure `auth.authorities.<name>.oidc` with the
required backchannel scopes, then restart because authority auth is
process-owned configuration.

For HTTP authority transport, enabled OIDC caller auth sends bearer caller
tokens to Nauthilus and does not also send Basic Auth. For gRPC authority
transport, enable `grpc.caller_auth.oidc.enabled` so RPCs carry bearer metadata.
The token cache is per process and in-memory only; it is not stored in Redis
and is lost on restart.

See `docs/operations/oidc-nauthilus.md` for the full migration and rollback
workflow. End-user mail `XOAUTH2` and `OAUTHBEARER` credentials are separate:
the Director forwards that bearer material to Nauthilus and does not locally
introspect or cache it.

## Why is pprof unavailable or forbidden?

pprof is disabled by default. When
`observability.profiles.pprof.enabled: false`, `/debug/pprof/*` returns `404`.
When pprof is enabled, every profile route lives on the control listener, uses
the same control-plane authentication as `/api/v1/*` and `/metrics`, and then
requires protected authorization.

An ordinary static bearer or mTLS actor does not automatically receive
protected profile access. OIDC callers need the ordinary control scope and the
configured protected scope, for example `nauthilus-director.protected`.

Treat profile files as sensitive incident artifacts. They can contain stack
frames, allocation paths, command-line detail and timing data.

## What should I do when reload is rejected?

Safe reload is atomic. A rejected reload leaves the old accepted config snapshot
active and does not rewrite YAML. Read the reload response and journal entry,
then either roll back the config edit and reload again or schedule a restart
for restart-required changes.

Reload is for listener additions/removals and backend or backend-pool changes
for new sessions. Restart remains required for auth, Redis, runtime control
listener settings, observability and pprof, routing, affinity, health,
maintenance, runtime override policy and edits to existing listener definitions.

See `docs/operations/reload-upgrade.md` for the full lifecycle checklist.

## How do I explain why a user would route to a shard or backend?

Use route lookup before changing runtime state. It is the safest first
diagnostic because it does not authenticate credentials, create sessions,
refresh leases, connect to a backend or mutate Redis:

```bash
$CTL route lookup \
  --protocol imap \
  --user alice@example.org \
  --backend-pool imap-default \
  --include-affinity
```

For delivery placement, diagnose the recipient path:

```bash
$CTL route lookup \
  --protocol lmtp \
  --recipient alice@example.org \
  --backend-pool lmtp-default \
  --include-affinity
```

If the answer is surprising, inspect the runtime facts that can affect
placement:

```bash
$CTL users affinity show alice@example.org
$CTL users backend-pin show alice@example.org
$CTL users hold show alice@example.org
$CTL users sessions alice@example.org
```

Remember the boundary: route lookup explains current routing state. It is not
an auth test, not a mailbox login and not a cleanup action. Active holders shown
with `--include-affinity` already existed before the lookup.

## How do I move a user from one shard to another?

Use a bounded placement hold to close the reconnect race, close active user
sessions, move the mailbox data outside the director, then set the director
runtime shard target before releasing the hold.

Example values:

```bash
CTL='nauthilus-directorctl --address http://director-control:9090'
USER='alice@example.org'
OLD_SHARD='mailstore-a'
NEW_SHARD='mailstore-b'
TARGET_BACKEND='mailstore-b-imap'
```

Inspect the current runtime state before changing anything:

```bash
$CTL users show "$USER"
$CTL users sessions "$USER"
$CTL users affinity show "$USER"
$CTL users backend-pin show "$USER"
$CTL route lookup --protocol imap --user "$USER" --backend-pool imap-default
```

For a large mailbox, pre-copy most data before the cutover window. This step is
owned by the mailbox platform, not by `nauthilus-director`:

```bash
mailbox-sync --user "$USER" --from "$OLD_SHARD" --to "$NEW_SHARD" --mode initial
mailbox-verify --user "$USER" --from "$OLD_SHARD" --to "$NEW_SHARD"
```

Start the cutover by holding new placements for this user:

```bash
$CTL users hold set "$USER" \
  --duration 15m \
  --reason "migrate alice from mailstore-a to mailstore-b"
```

The hold is only a placement gate. It does not choose a shard, choose a backend,
kill sessions, clear affinity or rewrite configuration.

Ask active sessions to close through the controlled runtime path:

```bash
$CTL users kick "$USER" \
  --reason "begin shard migration cutover"
```

Wait until the user has no active sessions:

```bash
while $CTL users sessions "$USER" | grep -q '^session_id='; do
  sleep 2
done
```

Run the final mailbox delta copy while placement is still held:

```bash
mailbox-freeze --user "$USER" --shard "$OLD_SHARD"
mailbox-sync --user "$USER" --from "$OLD_SHARD" --to "$NEW_SHARD" --mode delta
mailbox-verify --user "$USER" --from "$OLD_SHARD" --to "$NEW_SHARD"
```

Update the authoritative routing source for the user, for example the directory
attribute or identity database that Nauthilus exposes as the shard fact:

```bash
identity-set-shard --user "$USER" --shard "$NEW_SHARD"
```

Then set the director runtime move target:

```bash
$CTL users move "$USER" \
  --to-shard "$NEW_SHARD" \
  --strategy kick_existing \
  --reason "mailbox data is ready on mailstore-b"
```

Release the placement hold:

```bash
$CTL users hold clear "$USER" \
  --reason "migration complete"
```

Waiting and future sessions re-check runtime state after the hold clears and
place on the new shard.

Verify the result:

```bash
$CTL route lookup --protocol imap --user "$USER" --backend-pool imap-default
$CTL users affinity show "$USER"
$CTL users sessions "$USER"
```

Do not use `users backend-pin` as the cross-shard or cross-backend-node move
primitive. A backend pin is only an additional concrete-backend constraint when
the selected shard and any active or retained backend-node binding already
match. Use `users move --to-shard` for the shard transition, and let active or
retained affinity expire or be explicitly cleared before testing a different
backend node.

## When do I add a backend pin during a migration?

Add a backend pin only when the user must land on a concrete backend inside the
already selected shard and compatible backend node. This is useful for
controlled commissioning, repair or validation of one backend.

For a shard migration, first move the user to the new shard. Then, while the
hold is still active and no incompatible backend-node binding remains,
optionally pin the user to a backend in that same shard and backend node:

```bash
$CTL users backend-pin set "$USER" \
  --backend "$TARGET_BACKEND" \
  --strategy new_sessions_only \
  --reason "pin alice to validated target backend during cutover"
```

The target backend must belong to the selected shard and compatible backend
node for the relevant protocol and backend pool. If the user's selected shard is
still `mailstore-a`, a pin to `mailstore-b-imap` is not a move. If active or
retained affinity already binds the user to another backend node, the pin is not
a backend-node move either. These mismatches remain diagnostic and fail closed.

Clear temporary commissioning pins explicitly when they are no longer needed:

```bash
$CTL users backend-pin clear "$USER" \
  --reason "target backend validation complete"
```

## What does each user migration command do?

- `users hold set`: blocks new placement for one user for a bounded duration.
- `users kick`: marks all currently active sessions for that affinity key for
  cooperative closure. Locally owned streams close promptly; remotely owned
  streams close through heartbeat observation or lease expiry.
- `sessions kill`: marks one active session or reports that it is missing,
  stale-repaired or fail-closed ambiguous state.
- `users move`: changes the runtime shard target for future placement.
- `users backend-pin`: optionally constrains placement to one concrete backend
  after the selected shard and active or retained backend-node binding already
  match that backend.
- `users hold clear`: removes only the placement hold and wakes waiting
  placement attempts.
- `users affinity clear`: clears inactive affinity and pending override state.
  Use it only after the durable routing source is already correct and no active
  sessions remain.

## What is the migration-safe order for holders and affinity clear?

Use this order when a mailbox migration needs runtime evidence before the next
user is processed:

```text
route lookup -> hold -> kick/kill -> runtime reap -> verify sessions/users -> clear inactive affinity -> runtime reconcile aggregates -> verify summary and route lookup
```

Route lookup comes first because it explains current routing, active affinity,
retained bindings, holds and backend pins without authenticating credentials,
logging in, creating sessions or cleaning state. If lookup shows active holders,
those holders came from earlier protocol placement or LMTP delivery placement.

Set a bounded hold before the cutover so new authenticated placement waits
instead of racing the mailbox move:

```bash
$CTL users hold set "$USER" --duration 15m --reason "begin mailbox migration"
```

Then ask active holders to close. Use `users kick` for the normal
affinity-wide cooperative mark, and use `sessions kill` only for a specific
visible session that must be targeted:

```bash
$CTL users kick "$USER" --reason "close sessions for migration"
$CTL sessions kill "$SESSION_ID" --reason "target remaining session"
```

Wait for remote replicas to observe heartbeat control or for leases to expire.
Then run one bounded reaper pass before deciding that a holder is still active:

```bash
$CTL runtime reap \
  --reason "lease cleanup before inactive affinity clear" \
  --limit 1000 \
  --max-pass-duration 5s
```

Use `--dry-run` first when the operator only needs a non-mutating preview.
Verify with runtime reads and affinity diagnostics, not Redis inspection. Hidden
LMTP delivery holders do not appear in `users sessions`, so the affinity holder
count must also be inactive before normal clear:

```bash
$CTL users sessions "$USER"
$CTL users list --limit 100
$CTL users affinity show "$USER"
$CTL route lookup \
  --protocol imap \
  --user "$USER" \
  --backend-pool imap-default \
  --include-affinity
```

Use `users affinity clear` only after the runtime reads no longer show active
sessions, affinity diagnostics no longer show active holders and the durable
routing source, move or backend pin is already correct:

```bash
$CTL users affinity clear "$USER" --reason "clear inactive affinity after migration"
```

`affinity clear` is not a substitute for `users kick`, `sessions kill`, backend
drain, hard maintenance or mailbox-data movement. Normal affinity clear refuses
active holders; an active-clear path is an explicit exceptional operation, not
the migration default.

If the authoritative session and user reads are clean but `runtime summary`
still shows obsolete aggregate values, reconcile aggregate-only drift as a
separate explicit step:

```bash
$CTL runtime reconcile aggregates \
  --reason "repair aggregate summary after migration" \
  --limit 1000 \
  --max-pass-duration 5s
```

Then verify summary and route diagnostics:

```bash
$CTL runtime summary
$CTL route lookup \
  --protocol imap \
  --user "$USER" \
  --backend-pool imap-default \
  --include-affinity
```

Route lookup is verification only. It does not reap sessions, reconcile
aggregates, clear affinity, authenticate credentials or create protocol
sessions.

## Which move strategy should I use?

- `new_sessions_only` preserves active sessions and applies the target after
  active affinity drains.
- `kick_existing` marks active sessions for controlled closure and makes new
  sessions use the target once the control generation is active.
- `drain_existing` can create an audited temporary split where new sessions use
  the target while old sessions drain on the previous shard.

For a clean mailbox cutover, `hold set`, `kick`, final sync, `move
--strategy kick_existing`, and `hold clear` is the normal sequence.

## What if the hold expires before the migration is complete?

The hold is deliberately bounded. If it expires before the move or backend pin
is ready, waiting and future sessions continue through normal placement. Choose
a duration that covers the planned cutover window. If the operation is still in
progress, set a fresh audited hold before the old one expires.

## How do I test a new backend before general traffic reaches it?

Keep the backend out of normal weighted placement, then use a same-shard and
same-backend-node backend pin for one controlled test user. A backend pin
bypasses only the weight-zero placement exclusion for the pinned backend;
health, maintenance, runtime out, drain, connection limits, active or retained
backend-node affinity and protocol or pool mismatches still fail closed.

```bash
BACKEND='mailstore-c-imap'
USER='canary@example.org'

$CTL backends weight "$BACKEND" \
  --weight 0 \
  --reason "commission backend without general placement"

$CTL users backend-pin set "$USER" \
  --backend "$BACKEND" \
  --strategy kick_existing \
  --reason "canary test on commissioned backend"
```

Verify with route lookup and a real protocol login or delivery test:

```bash
$CTL route lookup \
  --protocol imap \
  --user "$USER" \
  --backend-pool imap-default \
  --include-affinity

$CTL users sessions "$USER"
$CTL backends show "$BACKEND"
```

When the canary is complete, either clear the pin and restore normal weight, or
leave the backend at weight `0` until a later rollout step:

```bash
$CTL users backend-pin clear "$USER" \
  --reason "canary backend test complete"

$CTL backends weight "$BACKEND" \
  --weight 100 \
  --reason "enable general placement"
```

## How do I take one backend out for planned maintenance?

Choose the least disruptive control that matches the maintenance goal:

- `backends out`: exclude the backend from new placement without implying
  session termination.
- `backends maintenance enable --mode soft`: mark soft maintenance, excluding
  new initial placements while preserving existing sessions and active pins by
  default.
- `backends drain --mode soft`: start an audited drain while active sessions
  close naturally.
- `backends drain --mode hard --grace-seconds <n>`: request active-session
  closure after an explicit grace period.

Typical soft maintenance:

```bash
BACKEND='mailstore-a-imap'

$CTL backends maintenance enable "$BACKEND" \
  --mode soft \
  --reason "planned storage maintenance"

$CTL sessions list --backend "$BACKEND" --limit 100
$CTL backends show "$BACKEND"
```

If the backend must stop receiving any new placement immediately:

```bash
$CTL backends out "$BACKEND" \
  --reason "remove backend from placement during maintenance"
```

For disruptive work after a declared grace period:

```bash
$CTL backends drain "$BACKEND" \
  --mode hard \
  --grace-seconds 60 \
  --reason "storage maintenance requires disconnect after grace"
```

Bring the backend back explicitly:

```bash
$CTL backends maintenance disable "$BACKEND" \
  --reason "maintenance complete"

$CTL backends in "$BACKEND" \
  --reason "backend ready for placement"
```

Use `backends runtime clear` only when the intent is to remove runtime
overrides for that backend. It is broader than disabling one maintenance flag.

## How do I drain a frontend listener during a deploy?

Listener controls are process-local in v1. They affect only the Director
instance addressed by `--address`, so repeat the command for each process behind
the external load balancer.

For a graceful local listener drain:

```bash
$CTL listeners drain imap \
  --mode soft \
  --reason "deploy director instance"
```

Soft drain closes the accept socket for new frontend connections and leaves
active local sessions running. For a hard drain, specify an explicit grace:

```bash
$CTL listeners drain imap \
  --mode hard \
  --grace-seconds 30 \
  --reason "stop director instance after grace"
```

After the instance is updated and ready, resume the listener from the current
typed configuration snapshot:

```bash
$CTL listeners resume imap \
  --reason "director instance back in service"
```

## How do I close one bad connection without kicking the whole user?

Use a session-scoped kill when one session is the problem. Use `users kick` only
when every active session for the user should reconnect or close.

Find the session:

```bash
$CTL users sessions alice@example.org
$CTL sessions show session-123
```

Kill only that session:

```bash
$CTL sessions kill session-123 \
  --reason "stuck client session"
```

Kick all sessions for one user:

```bash
$CTL users kick alice@example.org \
  --reason "force reconnect after account maintenance"
```

Both paths are runtime controls. They do not move mailbox data and do not edit
configuration.

## How do I list runtime state without accidentally walking everything?

Prefer bounded pages during incident triage:

```bash
$CTL sessions list --protocol imap --limit 100
$CTL sessions list --backend mailstore-a-imap --limit 100
$CTL users list --limit 100
```

If the output shows `more=true`, continue with the returned `next_cursor`:

```bash
$CTL sessions list --cursor '<next_cursor_from_previous_page>' --limit 100
```

Use `--all` only for deliberate operator exports or small test environments:

```bash
$CTL users list --all
```

The runtime summary is the better first command when you only need aggregate
counts:

```bash
$CTL runtime summary
```

Treat summary output as repairable operator evidence. It is intentionally not
routing authority and should be reconciled with `runtime reconcile aggregates`
when aggregate-only drift remains after authoritative reads are clean.

## How do I inspect configuration without leaking secrets?

Config dumps are read from the running Director. Redaction is the default:

```bash
$CTL config dump --defaults
$CTL config dump --non-default
$CTL config dump --non-default --format json
```

Protected output requires an explicit `--protected` request and may be rejected
by the server:

```bash
$CTL config dump --non-default --protected --format yaml
```

Do not use protected output in chat, ticket comments or shell history unless the
operational process explicitly allows it.

## How do I clean up stale runtime state after a shard-tag rename or controlled migration?

Use the official runtime-control path. Do not edit Redis manually as the normal
cleanup mechanism.

First verify that route lookup is only reporting state and not causing it:

```bash
$CTL route lookup \
  --protocol imap \
  --user "$USER" \
  --backend-pool imap-default \
  --include-affinity
```

Close or mark holders through the runtime API:

```bash
$CTL users kick "$USER" --reason "controlled migration cleanup"
$CTL sessions kill "$SESSION_ID" --reason "target stale visible session"
```

Run the bounded reaper for expired leases and repairable due/session locators:

```bash
$CTL runtime reap \
  --reason "controlled migration lease cleanup" \
  --limit 1000 \
  --max-pass-duration 5s
```

Verify authoritative reads. Remember that hidden LMTP delivery holders are not
shown in normal session lists, so affinity diagnostics must also show inactive
holders before normal affinity clear:

```bash
$CTL sessions list --all
$CTL users list --all
$CTL users affinity show "$USER"
```

Clear retained inactive affinity only when the durable routing source, move or
backend pin is already correct and holders are absent:

```bash
$CTL users affinity clear "$USER" \
  --reason "clear inactive affinity after shard-tag migration"
```

If `runtime summary` still reports obsolete aggregate counts after
authoritative sessions and users are clean, repair aggregate-only drift:

```bash
$CTL runtime reconcile aggregates \
  --reason "repair aggregate summary after shard-tag migration" \
  --limit 1000 \
  --max-pass-duration 5s
```

Stop and investigate when a command reports fail-closed authoritative
corruption, for example `ambiguous_state` or nonzero authoritative conflicts.
Those results are not stale-index cleanup. They preserve evidence that must be
understood before continuing.

## How do I clean up after an interrupted operator workflow?

Inspect first. Each clear command has a narrow meaning:

```bash
$CTL users hold show alice@example.org
$CTL users backend-pin show alice@example.org
$CTL users affinity show alice@example.org
$CTL users sessions alice@example.org
```

Clear only the state that belongs to the interrupted workflow:

```bash
$CTL users hold clear alice@example.org \
  --reason "aborted migration cleanup"

$CTL users backend-pin clear alice@example.org \
  --reason "aborted canary cleanup"
```

Use `users affinity clear` only when the affinity is inactive and the durable
routing source is already correct:

```bash
$CTL users affinity clear alice@example.org \
  --reason "clear inactive stale affinity after routing update"
```

Do not use `affinity clear` as a substitute for `users move`, `users kick`,
`sessions kill`, backend drain, hard maintenance or mailbox data migration. It
removes inactive runtime affinity or pending override state; it is not a
migration workflow by itself.

If the interrupted workflow left expired leases or aggregate-only summary drift,
use `runtime reap` and `runtime reconcile aggregates` with bounded limits and
auditable reasons. If authoritative state is corrupt, stop and investigate
instead of treating repair commands as a broad cleanup.

## How are IMAP, POP3 and ManageSieve bearer logins routed?

An `XOAUTH2` or `OAUTHBEARER` token is validated by Nauthilus introspection,
which names the account (`account_claim`) but not the directory routing facts
such as `mailShard`. Since `v1.1.2` the Director therefore sends one additional
no-credential identity lookup for the token account (listener protocol, method
`recipient_lookup`) and routes on the attributes Nauthilus returns, exactly as
for a password login. The token account stays authoritative: a lookup that
names another account or no known account fails authentication, and an
unreachable or failing lookup is a temporary failure, never a silent hash
placement. Only when the directory itself has no shard attribute does the
login fall back to the rendezvous hash, as a password login would; the lookup
metric reports that case as `reason_class=bearer_shard_missing`. Earlier
releases routed on token claims alone and could place bearer users on a store
that does not hold their mailbox. See `docs/operations/oidc-nauthilus.md`.

## Why are OAuth logins from Thunderbird refused while webmail works?

By default a bearer token must match the listener's `required_audience` or
`required_resource`. Natively registered mail clients receive tokens whose
audience is their own dynamically registered client id and that carry no
resource, so the default binding refuses them. Set
`token_binding: introspection_allowlist` on the listener (`imap.bearer`,
`pop3.bearer`, `sieve.bearer` or `jmap.auth.bearer`) together with a dedicated
`introspection_client`, and put the mail-client registration profile (and the
webmail client) on that client's Nauthilus `token_introspection` allowlist. The
provider then only reports allowlisted tokens as active for that client, and the
director accepts those plain user tokens while still refusing tokens bound to
another resource and still requiring the mail scope. See
`docs/operations/oidc-nauthilus.md` for the reasoning and the risks.

## How does JMAP proxying work, and why is there no default JMAP listener?

A `protocol: jmap` listener is an HTTPS reverse proxy for JMAP backends. It
forwards only `/.well-known/jmap`, `/jmap/api/`, `/jmap/upload/…`,
`/jmap/download/…` and `/jmap/eventsource/`; every other path is answered 404
and protocol upgrades (JMAP over WebSocket) are refused. The Director never
translates JMAP into IMAP. It reads method calls only when `jmap.services` gives
part of JMAP, such as submission, to another product than the mail store.

Every request is authenticated through Nauthilus: Basic with protocol `jmap`
and method `plain`, or Bearer through token introspection with the listener's
own resource/scope policy (optionally with a dedicated introspection client),
followed by a `recipient_lookup` identity lookup that must confirm the token's
account (another account is refused with 401). Routing uses the `mailShard`
attribute of that authenticated account, never account identifiers in the URL.
A missing shard attribute is refused with 403 by default instead of falling
back to the rendezvous hash, because a hashed JMAP account would silently
synchronise an empty mailbox on the wrong shard. Placement, holds, pins,
maintenance and `users kick` apply as for IMAP; event streams are listed as
sessions with `protocol=jmap`.

There is no default JMAP listener because default listeners merge into every
deployment's configuration: a default would open a new port on upgrade and
require a certificate that existing deployments do not have. Add the listener,
pool and backends explicitly; see `docs/operations/jmap.md` and
`nauthilus-director.yaml(5)`.
