# M9 Follow-up: JMAP Services

Status: in implementation.

A JMAP client knows one session, one API URL and one event stream. The products
behind it are separate: a mail store owns mail, and a mail transport may own
submission. This follow-up lets a JMAP listener route each method call to the
product that owns its data type and join the products to one session. RFC 8620
foresees such a proxy (section 3.3, `createdIds`; section 5.8).

It extends `M9_JMAP_PROXY_SPEC.md`. The earlier rule that the director never
interprets JMAP method calls now holds for listeners without services only.
Still out of scope: protocol translation, mailbox semantics, joining accounts of
several mail stores, WebSocket and CORS.

## Terms and Configuration

The pool of the listener is the *primary*: the mail store chosen by the
account's shard. A *service* owns capabilities and the data types of their
methods:

```yaml
director:
  listeners:
    jmap:
      backend_pool: jmap-default
      jmap:
        services:
          submission:
            backend_pool: jmap-submission
            capabilities: ["urn:ietf:params:jmap:submission"]
            data_types: [Identity, EmailSubmission]
            timeout: 5m
```

- The owner of a method call is the service whose `data_types` contain the part
  of its name before the slash. Everything else belongs to the primary: `Core`,
  mail, blobs, `PushSubscription` and names nobody knows.
  `Principal/getAvailability` belongs to the owner of
  `urn:ietf:params:jmap:principals:availability`.
- `shared_types` names types whose objects a service has besides the primary; see
  [Shared Types](#shared-types).
- `timeout` bounds one API request at the service, the body of its answer
  included (default 5m). A submission may take as long as its transport needs.
- Validation refuses a capability or data type with two owners,
  `urn:ietf:params:jmap:core`, the data types `Core`, `Blob` and
  `PushSubscription`, an unknown pool, a pool of another protocol, the pool of
  the listener itself, and a service pool whose backends differ in `shard_tag`.
  A service has no shards: every backend of its pool serves every account.

- A service with the submission capability must own `Identity` and
  `EmailSubmission`.

Without `services` nothing changes; no request or response body is read.

## Service Backends

The runtime-aware selector picks the backend, so health, weight, drain and
maintenance apply. No placement state is opened: a service holds no mailbox, and
its request must not keep the binding of the account's mail store. The transport
belongs to the frontend connection, starts with the PROXY v2 header of the
client and passes `Authorization` unchanged, as for the primary. `Cookie` is
removed. An idle connection to a service is closed after at most 30 seconds, so
that a product which closes it later never cuts off a request being written.

The contract for a product behind a joined listener:

- 4xx and 503 mean that no method was executed. Anything else leaves the outcome
  of a change open.
- `createdIds` of the request is honored and returned.
- It accepts the same credentials as the primary.
- It keeps an idle connection for longer than 30 seconds.
- `/jmap/healthz` answers a health probe.
- The primary has its own implementation of the owned capabilities switched off.

A service may read from the mail store while it answers. It does so through a
second listener without services, never through the joined one, where a request
would lead back to the service. A service that is misconfigured this way runs into
the memory budget of the account and gets 503. All its reads arrive from its own
address, so a limit per client address at the mail store has to allow for them.
The director holds the placement of the primary
only while a request to the primary runs and never while it waits for a service,
so an operator's hold or move of the user cannot lock the two against each other.

## Session

`GET` and `HEAD /.well-known/jmap` read the primary's session and then, at the
same time, the one of each service, with the client's credentials.

- A status other than 200 of the primary is the answer.
- Owned capabilities are removed from the primary's `capabilities`,
  `accountCapabilities` and `primaryAccounts` and taken from their service.
- The accounts are the primary's. What a service says about another account is
  dropped.
- `maxSizeRequest`, `maxConcurrentRequests`, `maxCallsInRequest`,
  `maxObjectsInGet` and `maxObjectsInSet` are the smallest value of all
  products, `maxCallsInRequest` at most 64. The rest of the core capability, the
  URLs and everything else are the primary's.
- A service that gives no usable session within 10 seconds is left out: its
  capabilities are missing, and the reason is logged.
- `state` is the primary's value. When a service was left out, a suffix is
  added, so the next API response shows another state and the client reads the
  session again, until the service is back. Without it, a client that asked at
  the wrong moment could not send for as long as it runs. A changed value of
  a service alone, such as a limit or the longest delay for sending, moves no state,
  because no API response could show it. A client sees it with its next session.

The answer carries `Cache-Control: no-cache, no-store, must-revalidate` and no
validator.

## API Requests

The request body, already bounded, is read into memory after authentication. It
must be I-JSON (RFC 7493), with unique member names at every depth, and its top
level and every invocation are parsed strictly: exact member names, a string, an
object and a string per call.

1. **Doubtful.** A body that does not pass is refused with `notJSON` or
   `notRequest`. The products read such a body in their own ways, one of them
   perhaps as a call the director did not see.
2. **Pure primary.** A request that names neither an owned capability nor an
   owned data type goes to the primary with the bytes the client sent, and the
   response is streamed. If only `using` names an owned capability, that entry is
   removed and nothing else changes.
3. **Mixed.** Otherwise the calls are divided into runs of one owner and
   executed in order. More than 64 calls are refused (`limit`,
   `maxCallsInRequest`), and so is a request beyond the limits of a service it needs.

A capability in `using` that a service does not offer gives `unknownCapability`.
Limits and capabilities come from the last session of the service. A mixed request
reads it again when it is older than five minutes, or 30 seconds after the service
gave none; until the service has given one, nothing is known and nothing refused.
The session of any user counts for all, so a service must offer its capabilities and
limits to every user alike. A request may have 200,000 member names; one with more is
refused (`limit`, `maxSizeRequest`).

For every run the director sends one request:

- `using` holds what the client named and the owner has: the capabilities of the
  service and `urn:ietf:params:jmap:core`, or for the primary everything no
  service owns.
- `createdIds` holds the client's map and what earlier runs returned. The
  director always sends it, so each product returns its creations. The client
  gets the map only if it sent one.
- A result reference (`#name`, RFC 8620 section 3.7) to a call of an earlier run
  is resolved by the director; one within the run stays. A reference that does
  not resolve gives the method error `invalidResultReference`; its call is left out
  of the request, which is not divided for it.
  The first response with the call ID counts. Resolved values may occupy as much as
  a request body, and the responses read for them 128 MiB; more gives `requestTooLarge`.

`using` must be known before anything runs. When the first run belongs to a
service, the director first sends the primary a `Core/echo` with the primary's
part of `using`. Any answer but a JMAP response is the answer to the client, and
nothing has happened.

The responses are joined in order. `sessionState` is the primary's, from its last
answer or the echo. If the primary never answered, it is a value no session has,
so the client reads the session again. Responses must belong to a call of their
run; an answer with a foreign one is unreadable. A call without a response gets the
error of an open outcome.

**Failures.** RFC 8620 lets later calls run after one failed, and results of
earlier ones must not be lost:

| What failed | Result |
| --- | --- |
| The first run, at the primary | Status and body of the primary, or 502/504, as without services |
| The first run, answered with 401 | 401, so that the client brings other credentials |
| A run that was certainly not executed: no backend, no connection, status 4xx or 503 | `serverUnavailable` for each of its calls; `forbidden` after 401 and 403, `serverFail` after 400 and 413 |
| A run whose outcome is open: connection lost, timeout, another 5xx, unreadable or oversized response | `serverUnavailable` for each call that only reads (`/get`, `/changes`, `/query`, `/queryChanges`, `/parse`, `/lookup`, `/validate`, `/echo`), `serverPartialFail` for all others |

No sub-request is ever repeated: a repetition could send a message twice. An
`Idempotency-Key` of the client is not passed on in a divided request, because it
names that request and not each of its parts. When
the client goes away, the running sub-request is canceled and no further one
starts.

The timeout of a product bounds each of its requests. Once the largest of these
timeouts has passed since the start, no further run begins (`serverUnavailable`).

The responses of one client request may hold 12 MiB and 4 MiB more for each run with
a change, or 64 MiB for all changes if there are more than 16. Runs that only read are not sent when they would take the share of a later
change (`requestTooLarge`), so the answer to a change always has its share. A pure primary request has no such limit.

Bodies and held responses count against a budget of 1 GiB per listener and
128 MiB per account, the held responses against one of their own, so that a slow
service does not keep others from the mail store. A request beyond it gets 503 with
`Retry-After`.

## Shared Types

`Principal`, `ShareNotification` and `PushSubscription` can be in `shared_types`. A
call for them is a run of its own. The director sends it to the primary and then to
each service that shares the type, and makes one response of the answers. For
`Principal` and `ShareNotification` a service takes part only if `using` names one of
its capabilities; without that the call belongs to the primary.

| Method | Joined response |
| --- | --- |
| `/get` | Objects by ID. Of one that several have, objects within it are united, and other properties are the first that is not null; a `name` equal to the ID counts only if there is no other. After `requestTooLarge` or `rateLimit` a product is asked for all that it shows, and by ID only for what no other product has. `notFound` has what none has. |
| `/changes` | What happened to the joined object: one that another product still has is updated and not destroyed, one that another had before is updated and not created. For that the director asks all products for all changes, and which of them have the objects that came or went. More than `maxChanges`, or a product that gives only a part, is `cannotCalculateChanges`; so is a product that has the account now and did not before. |
| `/query` | Every product gives its whole result, in several parts if it limits them. The director unites and sorts them and cuts the wanted part out. The state is a digest of the IDs in order. `canCalculateChanges` is false. Each product applies the filter to what it knows itself, and one that it does not know holds for none of its objects. Text is compared by `i;ascii-casemap`, `i;unicode-casemap` or `i;octet`; another `collation` is `unsupportedSort`. The products do not learn of the order. |
| `/queryChanges` | `cannotCalculateChanges` |
| `/set` | `create` and `update` go to the first product, `destroy` to all. An object is destroyed if one product did so. |

- The state is `nd1.` and the encoded states of all products by name. A state without
  one of each product gives `cannotCalculateChanges`, or `stateMismatch` for `ifInState`.
  If a product does not know its `oldState`, the joined one is null.
- An error of one product is the response. If another one has changed something
  before, it is `serverPartialFail`. Only `accountNotFound` counts as a product without
  objects, because a shared account can belong to one product alone.
- Without a mail store the service that leads answers alone.
- A result reference that points to no earlier response gives `invalidResultReference`.
- In a joined event stream each product tells of a shared type. The states in it are
  those of the product and not the joined ones; a client that finds another state
  than its own asks for the changes.

**Push subscriptions.** The primary decides, and its answer counts. After it the
service gets what the primary has done:

- `create` with the additional property `id`, the one that the primary gave, and with
  its `expires`. The subscription goes to the service whatever its `types` are, because
  they can change.
- `update` of what the primary updated, without a `verificationCode`, which was the
  primary's. A change with a code that the primary refused goes to the service. If the
  service accepts it, the subscription is updated, and the primary gets the rest of the
  change without the code.
- `destroy` always.

The answer names the earliest `expires` of all products. A service that fails or takes
longer than 10 seconds changes nothing in the answer. If it answers `notFound` for a
subscription that is to last longer, the primary ends it and the answer is `notFound`.
`/get` goes to the primary alone; subscriptions that only the service has end by
themselves.

If the sessions name different values of `applicationServerKey`, the service gets no
new subscriptions, and a warning is logged. Before the first creation the director reads
both sessions if no client has done so yet.

## Event Source

The types asked for decide:

- Only types of the primary: one stream, unchanged.
- Types of services too, shared ones included, or `*`: one stream to the primary, which checks the
  parameters, and one to each owner, joined to one.

In a joined stream each event passes with the types its sender owns; an event
without any is dropped. Pings come from the primary. `closeafter=state` ends the
stream after the first state event. The event ID contains the last ID of every
stream, and a reconnection gives each product its own back.

The primary's stream carries the session lease, as without services; its end is
the end of the joined stream. A service stream that ends or cannot be opened is
opened again in the background, after a partly random time of up to 60 seconds, with
its last ID. Without
one it is asked from an ID no product has, so that it names its current states. The
same holds for each product whose ID is missing when a client returns. A client that
does not take an event within 30 seconds loses the stream.
The client notices nothing but later news. When a service answers 401
after it had served the stream, the joined stream ends and the client returns with
other credentials. A service that never took them is only tried again. The drain of a
service backend does not cut its streams; they end with the product.

Web push covers the primary's types, and those of a service that shares
`PushSubscription`.

## Observability

Each request keeps its one `jmap.request` event. Each request to a service adds
one with the service's pool as `backend_pool` and its own status and reason. A
service left out of the session logs at info level. Account names, method
arguments and IDs are never logged.

## Security

- The client's credentials go to the primary and to the configured service pools
  only. All verify them. They are valid for the whole mailbox: a service is trusted
  like the mail store. It uses them for this mail store only and never keeps or
  logs them. The director follows no redirect.
- Services see only their own calls, the resolved arguments of them and
  `createdIds`.
- Bounds: request body, 64 calls, the size of responses, the memory budget,
  1 MiB for a session, 64 KiB for one event, 4 KiB for an event ID.
- Result references resolve only against the responses of the same request.

## Tests

- Unit: owner table, runs, `using`, references with `*`, session join, event IDs.
- Package tests with a primary and a service over TLS and PROXY: untouched
  bytes without owned types, a mixed request with creation IDs and references in
  both directions, each row of the failure table, no repetition, no placement
  held during a service request, session with and without the service, joined
  events with reconnection.
- Package tests with shared types: each method of the table, products without the
  account, a failure after a change, subscriptions with one ID and two codes, events.
- E2E with the real binary: session, mixed request and event stream of one user.
