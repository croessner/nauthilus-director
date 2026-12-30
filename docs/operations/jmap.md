# JMAP Reverse Proxying

`nauthilus-director` can route JMAP (RFC 8620, RFC 8621) clients to JMAP
backends per account. A JMAP listener is an HTTPS reverse proxy: it
authenticates every request through Nauthilus, resolves the account's shard
with the same routing facts the mail protocols use, holds director placement
state while the request runs and forwards the request unchanged to the selected
JMAP backend.

The director never translates between JMAP and IMAP, POP3, LMTP or ManageSieve,
never aggregates accounts across backends, and reads JMAP itself only on a
listener with [services](#services). A deployment whose backends do not speak JMAP cannot use this
listener.

## Request Flow

```text
JMAP client
  -> HAProxy or another TCP proxy (optional, PROXY v1/v2 from trusted CIDRs)
  -> nauthilus-director JMAP listener (implicit TLS, HTTP/1.1)
      -> path and method allowlist, header and body limits
      -> Basic: Nauthilus password check (protocol jmap, method plain)
         Bearer: introspection with the listener token policy,
                 then identity lookup (protocol jmap, method recipient_lookup)
      -> routing by the authenticated account (shard attribute, fail closed)
      -> user hold gate, operator pins, maintenance, active affinity
      -> short request hold, or a session lease for event streams
      -> backend connection owned by this client connection
         (PROXY v2 with the client address, verified TLS)
          -> JMAP backend (re-verifies the Authorization header)
```

## Listener And Transport

A JMAP listener is configured under `director.listeners.<name>` with
`protocol: jmap`. The default configuration defines no JMAP listener, so an
upgrade never opens a new port by itself.

- `tls.mode` must be `implicit`. The listener advertises only `http/1.1` in
  ALPN; HTTP/2 is not offered, so one frontend connection always belongs to one
  client.
- `proxy_protocol` works exactly as for the mail listeners: a peer inside
  `trusted_cidrs` sends one PROXY v1 or v2 header before TLS, and its source
  address becomes the client address for Nauthilus, logs and the backend.
- HAProxy health checks with `check-send-proxy` send a PROXY v2 `LOCAL` header
  (v1: `PROXY UNKNOWN`), which a listener refuses by default. Set
  `proxy_protocol.accept_local: true` on a listener that HAProxy checks: a
  trusted peer's `LOCAL`/`UNKNOWN` connection is then accepted and keeps its
  real TCP endpoints, while untrusted peers are still refused before anything
  is read. Point the check at `jmap.health_path`, for example
  `option httpchk GET /director/healthz` with `check check-ssl
  check-send-proxy`. Accepted LOCAL connections are counted with
  `result="local"` in `nauthilus_director_listener_lifecycle_total`.
- The TLS handshake and the request header are bounded by
  `jmap.timeouts.read_header`. The whole request, including an upload body, is
  bounded by `jmap.timeouts.read`. Idle keep-alive connections close after
  `jmap.timeouts.idle`. There is no write timeout, so event streams stay open
  for as long as the client and the backend keep them.
- Listener drain and shutdown disable keep-alive and close idle connections at
  once; running requests and event streams continue until they end, the hard
  drain grace expires or the shutdown deadline closes them. Resume enables
  keep-alive again.
- `jmap.health_path` (for example `/director/healthz`) optionally answers 200
  locally, without authentication and without touching a backend, for load
  balancer checks.

## Proxied Surface

Only these paths are forwarded, and the trees of open
[CalDAV and CardDAV](#caldav-and-carddav) entrances; everything else is answered 404
without authentication:

| Path | Methods | Endpoint label |
| --- | --- | --- |
| `/.well-known/jmap` | GET, HEAD | `session` |
| `/jmap/api/` (also `/jmap/api`) | POST | `api` |
| `/jmap/upload/{accountId}/` | POST | `upload` |
| `/jmap/download/{accountId}/{blobId}/{name}` | GET, HEAD | `download` |
| `/jmap/eventsource/` (also `/jmap/eventsource`) | GET | `eventsource` |

A path that is not in canonical form, such as `/jmap/api/../healthz` or
`/jmap//api/`, is not forwarded. The backend's own `/jmap/healthz` is not
reachable through the listener. Upload and download paths need at least one
segment after `/jmap/upload/` or `/jmap/download/`. A method the endpoint does
not accept, including `OPTIONS`, is answered 405 with an `Allow` header before
authentication. A request with an `Upgrade` header is answered 400: no request
switches protocols, and `Connection`/`Upgrade` are additionally removed from
every forwarded request.

Request bodies are limited to `jmap.limits.max_request_body_bytes` (default
10 MiB) and uploads to `jmap.limits.max_upload_body_bytes` (default 50 MiB).
A declared `Content-Length` above the limit is answered 413 before
authentication; a streamed body that grows past it is cut off and answered
413. Headers are limited to `jmap.limits.max_header_bytes` (default 64 KiB).
Choose limits at least as large as the backend's own (`max_size_request`,
`max_size_upload`), or clients see the director's 413 before the backend's
JMAP-level error.

Request and response bodies are streamed, never buffered, except on a listener with
[services](#services). Range requests,
`Content-Disposition`, `Content-Security-Policy`, `X-Content-Type-Options`
and every other end-to-end header pass through unchanged; hop-by-hop headers
are handled per HTTP. The `Host` header keeps the public name the client used.
Client-supplied `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Client-IP` and
`True-Client-IP` headers are removed: the client address reaches the backend
only through the PROXY header of the backend connection.

### Session Resource

The session resource is passed through unchanged. The backend must advertise
the director's public URL (`apiUrl`, `downloadUrl`, `uploadUrl`,
`eventSourceUrl`). When `jmap.public_base_url` is set, the director compares
the origin of these four URLs in every successful session response with it and
logs a `jmap.session_url` warning naming the mismatching property; it does not
rewrite the document.

## Services

The mail store of an account need not serve every part of JMAP. A mail transport,
for example, may own submission. `jmap.services` gives capabilities and data types
to such products, and the director joins them with the mail store, the *primary*,
to one JMAP server for the client:

```yaml
jmap:
  services:
    submission:
      backend_pool: jmap-submission
      capabilities: ["urn:ietf:params:jmap:submission"]
      data_types: [Identity, EmailSubmission]
      timeout: 5m
```

- **Method calls** go to the owner of their data type, the part of the name before
  the slash. Everything no service owns goes to the primary. A request for the
  primary alone passes unchanged, except that owned capabilities are removed from
  `using`. A request for several products is divided into runs that are executed in
  order; the director resolves result references between them and passes creation
  IDs on. No part is ever sent twice.
- **The session** has the accounts and URLs of the primary, the owned capabilities
  of their services and the smallest request limits of all products. A service that
  does not answer within 10 seconds is left out. The state of such a session differs
  from the one that every API response names, so a client that compares them reads
  the session again; another client finds the capability when it next connects.
- **Event streams** with owned types are joined from the streams of the products.
  Alerts (`calendarAlert`) come from the service that owns `CalendarEvent`, for clients
  that ask for the type `CalendarAlert` or for all types. Those of tasks (`taskAlert`,
  `TaskAlert`) come likewise from the owner of `Task`.
  Web push covers the types of the primary, and those of services that share
  `PushSubscription`, see [below](#types-that-several-products-have).
- **Failures.** If one product fails, the calls for the others still count. Its own
  calls get `serverUnavailable` when nothing happened and `serverPartialFail` when
  the outcome of a change is open.
- **Refusals.** A request that is not strictly a JMAP request object, down to unique
  member names, is refused with `notJSON` or `notRequest`, because two products could
  read it differently. So is one that exceeds the limits of a service it needs or
  names a capability the service does not offer, before any part of it is executed.
  The director learns both from the session of the service and reads it at most every
  five minutes for this purpose.

All backends of a service pool serve every account: they share one `shard_tag`, and
a service request opens no placement. Selection, health, weight, drain and
maintenance work as for other pools. Bodies and answers of divided requests are
held in memory, bounded per request (12 MiB of answers and up to 64 MiB for those
to changes), per account (128 MiB) and per listener (1 GiB). Requests and sessions
have a second budget of the same size, so that a slow service refuses nobody the
mail store. Beyond them the answer is 503 with `Retry-After`. The budgets count the
documents; parsed ones occupy more, so give the process memory in reserve.

A service that reads messages from the mail store needs a second JMAP listener
without `services`, reachable for the service only. On that path every request comes
from the address of the service, so limits per client address must allow for it.

Before a capability gets a service, switch off the primary's own implementation.
The service receives the credentials of the user, as the mail store does; treat it
with the same trust. [Backend requirements](#backend-requirements) names what it
must fulfill.

### Services With A Login Of Their Own

Some accounts have calendars and no mailbox, and a password or a token may be good
for calendars only. A service that names a `protocol` has its own login area at the
authority; one without belongs to the mail login (protocol `jmap`):

```yaml
jmap:
  auth:
    bearer:
      # A token is good for JMAP if it names one of these besides the binding.
      accepted_resources: ["https://mail.example.org/.well-known/jmap"]
      # Compare the subject of a token with the unique user ID of the lookup, also
      # for the mail login.
      require_subject: true
  services:
    groupware:
      backend_pool: groupware
      capabilities: ["urn:ietf:params:jmap:calendars", "urn:ietf:params:jmap:contacts"]
      data_types: [Calendar, CalendarEvent, CalendarEventNotification, ParticipantIdentity, AddressBook, ContactCard]
      protocol: jmap-groupware
      required_scopes: ["urn:ietf:params:oauth:scope:calendars", "urn:ietf:params:oauth:scope:contacts"]
      blob_prefix: gw-
```

- **Passwords** are checked once, with the protocols of the services in
  `further_protocols` (Nauthilus 4.4.0). The answer names those the password is good
  for. An older Nauthilus refuses such a request over HTTP. Over gRPC it checks `jmap`
  alone and names none; then all services are open to the login, and each checks the
  password itself.
- **Tokens** are introspected once. The mail store needs `required_scope`, a service
  one of its `required_scopes`. For each area whose scope the token has, the director
  looks the account up with the protocol of the area. The lookup must find the same
  account, and for a service the same unique user ID as the subject of the token, so
  the authority must answer with one. A valid token without any of the scopes is
  refused with 403 and `insufficient_scope`.
- **What the login is not good for** is missing in the session, and a request that
  names such a capability is refused with `unknownCapability`. Without the mail login
  nothing goes to the mail store and no placement is opened: the service with a
  `blob_prefix`, else the first by name, answers the session, the core methods,
  uploads and the event stream instead. Such a stream is no mail session: it has no
  lease, does not appear in `sessions list`, and ends with the listener or when the user
  is disconnected on this instance. A person whom the search for `jmap` does not
  find has no mailbox. A search that fails for the moment is no absence: the request
  is answered 503.
- **Files.** Downloads whose blob ID begins with the `blob_prefix` of a service go to
  it, all others and all uploads to the primary.
- **Accounts** that only such a service knows, for example with shared calendars,
  are added to the session with its capabilities.

### Types That Several Products Have

Some objects exist in more than one product: the persons and groups with whom
something can be shared (`Principal`), the news about it (`ShareNotification`) and the
push subscriptions. `shared_types` names those that a service has besides the primary,
and the director joins them:

```yaml
jmap:
  services:
    groupware:
      capabilities:
        - urn:ietf:params:jmap:calendars
        - urn:ietf:params:jmap:contacts
        - urn:ietf:params:jmap:principals:availability
      shared_types: [Principal, ShareNotification, PushSubscription]
```

- **Principals and notifications.** A request that names a capability of the service
  in `using` gets the objects of all products; any other request sees the primary
  alone, as if there were no service. An object that several products know is one with
  the properties of both, so **all products must give a person the same principal ID**.
  A product that refuses to look for many unknown IDs at once is asked again only for
  those that no other one has. A `name` that only repeats the ID or the `email` gives way to a better one.
  Changes are possible with the joined states; more of them than the client takes at
  once, and `queryChanges`, are answered with `cannotCalculateChanges`. Each product
  judges a filter by what it knows itself, so a principal of which one product knows the
  name and another one the account does not match a filter with both. If one product does not answer, the call fails: a part of
  the list would look like a removal of the rest.
- **Free and busy times** (`Principal/getAvailability`) come from the service that owns
  `urn:ietf:params:jmap:principals:availability`.
- **Push subscriptions** are created at the primary first and then at the service, which
  must offer the capability `https://nauthilus.org/ns/jmap/joined-subscriptions`. JMAP
  leaves the ID to the server, so the director names this extension in `using` when it
  calls `PushSubscription/set` there. With it the service accepts the property `id` of a
  new subscription and uses it as the ID; without it the service refuses the property. Each
  product sends its own verification code for this ID, and the client confirms each, in
  the order in which they come. A client that ignores a second code gets the news of one
  product only. If the service does not take a subscription, mail is still announced and
  calendars are not. When the client asks for a longer life of it, the subscription ends
  with `notFound`, so that the client makes a new one for both.
- **One push key.** If the primary names an `applicationServerKey` (RFC 9749), the
  service needs the same key pair, because a program can subscribe with one key only. A
  service with another key gets no subscriptions; the log says so.
- **Without a mailbox** the service that leads answers these calls alone.

## CalDAV And CardDAV

`jmap.dav` opens the trees `/caldav/` and `/carddav/` of a JMAP listener and forwards
them unchanged to a product. Each is closed without a `backend_pool`:

```yaml
jmap:
  dav:
    caldav:
      backend_pool: groupware
      protocol: caldav            # default: the name of the entrance
      required_scopes: ["urn:ietf:params:oauth:scope:calendars"]
      accepted_resources: ["https://mail.example.org/", "https://mail.example.org/caldav/"]
      timeout: 5m
    carddav:
      backend_pool: groupware
      required_scopes: ["urn:ietf:params:oauth:scope:contacts"]
      accepted_resources: ["https://mail.example.org/", "https://mail.example.org/carddav/"]
```

- `/.well-known/caldav` and `/.well-known/carddav` redirect to an open tree without a
  login (RFC 6764).
- Every other request needs a login, `OPTIONS` included. Passwords and lookups use the
  `protocol` of the entrance. A token must name one of its `accepted_resources`; the
  binding of the listener does not count here.
- The methods of WebDAV, CalDAV and CardDAV pass without locks. The `Destination` of
  `COPY` and `MOVE` must lie in the same tree, else the answer is 403. Bodies are limited to
  `limits.max_request_body_bytes`. No placement is opened, cookies are removed in both directions.
- The pool is one of protocol `jmap` whose backends share a `shard_tag`, as for
  services, and may be the pool of a service.

## Finding The Login Server

With `auth.bearer.metadata.enabled` (default off) the listener publishes the metadata
of RFC 9728 for every accepted resource below `public_base_url` at
`/.well-known/oauth-protected-resource/<path>`, without a login, and names it in every
`Bearer` challenge. A challenge at a deeper address names the metadata of the entrance:

```yaml
jmap:
  public_base_url: https://mail.example.org
  auth:
    bearer:
      metadata:
        enabled: true
        authorization_servers: ["https://login.example.org"]
```

The published names come from `public_base_url`, never from the `Host` header. A program
that follows the RFC asks for a token for the address it started with. Therefore
the addresses `<public_base_url>/.well-known/jmap`, `/caldav/` and `/carddav/` are then
accepted without being listed, each at its own entrance only; register them at the login
server. `/.well-known/oauth-protected-resource` itself describes the whole server
if tokens for `public_base_url` are accepted, with the scopes of the entrances that do so. The products behind the director compare
the resource themselves: a token for `/.well-known/jmap` opens only those that accept
this resource too.

## Authentication

Every request is authenticated; there are no sessions or cookies at the
director.

- **Basic** (`jmap.auth.basic.enabled`, default on): the user name and
  password go to the listener authority with protocol `jmap` and method
  `plain`. The authority result supplies the canonical account and the routing
  attributes.
- **Bearer** (`jmap.auth.bearer.enabled`, default off): the token is
  introspected (RFC 7662) at the introspection endpoint and with the client
  credentials of the listener authority
  (`auth.authorities.<name>.mechanisms.bearer.introspection`), but with the
  listener's own token policy: `required_audience` and/or `required_resource`
  (for example the RFC 8707 resource `https://mail.example.org/`, matched in
  the token audience as Nauthilus issues it or in a `resource` claim),
  `required_scope` and `account_claim`. The mail SASL bearer policy of the
  authority is never inherited. `jmap.auth.bearer.introspection_client`
  optionally gives the listener its own introspection client (`client_id`,
  `auth_method`, and `client_secret_file` or `client_private_key_file` with
  `client_key_id`/`client_assertion_alg` for `private_key_jwt`), replacing the
  authority's client credentials for this listener only (IMAP, POP3 and
  ManageSieve have the same option under `imap.bearer`, `pop3.bearer` and
  `sieve.bearer`). Without `client_id` the authority client is inherited.
  `jmap.auth.bearer.token_binding: introspection_allowlist` (default
  `audience_resource`) additionally accepts plain user tokens of natively
  registered clients that Nauthilus reports active for that dedicated client;
  it requires `introspection_client.client_id`, makes `required_audience` and
  `required_resource` optional and is explained in
  `docs/operations/oidc-nauthilus.md`. Secrets are accepted only as files; the file is checked
  for readability when the listener starts (a failure names the setting, never
  the path or content) and read again for every introspection, so rotation
  needs no restart. The token's account is then looked up without
  a credential (protocol `jmap`, method `recipient_lookup`), and the lookup
  result supplies the routing attributes, including the shard attribute that a
  token alone does not carry. The token account stays authoritative: the
  lookup must return the same canonical account (compared case-insensitively),
  otherwise the request is refused with 401 and reason class
  `bearer_account_mismatch` (since `v1.1.2`; earlier releases adopted the
  lookup's account).

| Situation | Answer |
| --- | --- |
| No `Authorization` header | 401 with `WWW-Authenticate: Basic realm="…", charset="UTF-8"` and/or `Bearer realm="…"` |
| Unsupported scheme, malformed or oversized credential | 401 with the challenges, `error="invalid_token"` on Bearer |
| Rejected password, inactive token, wrong audience/resource, unknown account | 401 with the challenges |
| Valid token without a scope for anything behind the entrance | 403 with `error="insufficient_scope"` and the scopes, reason class `insufficient_scope` (401 in earlier releases) |
| Token whose identity lookup names another account | 401 with the challenges, `error="invalid_token"` on Bearer, reason class `bearer_account_mismatch` |
| Authority unreachable or temporary failure | 503 with `Retry-After` |

The `Authorization` header is forwarded to the backend unchanged; the backend
verifies every request itself, so JMAP backends use `auth.mode: none` at the
director and need no master user.

### Authentication Cache

Successful results are cached in process for `jmap.auth.cache.ttl` (default
30s, at most 10m) and up to `jmap.auth.cache.max_entries` (default 10000,
least recently used first out). The key is an HMAC-SHA-256, under a random key
created at process start, of the scheme, the credential, the client address and the entrance,
so neither the credential nor a reusable digest of it is kept, a restart
invalidates the cache and every new client address reaches Nauthilus again.
Rejected and failed credentials are never cached, nor are successful ones that the
authority marks with `no_store`, such as app passwords. Over HTTP Nauthilus gives this
mark only if a service or DAV entrance has a protocol of its own, over gRPC always. The cache only saves the
routing decision: the backend still verifies the credential of every request,
so a revoked password or token stops working at the backend immediately.

Credentials, tokens and `Authorization` headers never appear in logs, traces,
metrics or error responses.

## Routing

Requests are routed strictly by the authenticated account. Account identifiers
in the request path (`/jmap/upload/{accountId}/`, shared accounts in
`/jmap/download/…`) are never used for routing; access to other accounts is the
backend's authorization decision.

The shard comes from the `director.routing.auth_attributes.shard_tag`
attribute of the authority result (`mailShard` by default). When the attribute
is missing, JMAP fails closed by default:

| `jmap.routing.missing_shard` | Answer |
| --- | --- |
| `forbidden` (default) | 403 — the client should not retry with the same account |
| `unavailable` | 503 with `Retry-After` |
| `hash_fallback` | route by the rendezvous hash over the configured shards, like the mail protocols |

The mail protocols fall back to hashing when the directory has no shard
attribute for an account, whether the login used a password or a bearer token
(IMAP, POP3 and ManageSieve bearer logins resolve the token account through the
same identity lookup since `v1.1.2`), because an IMAP session that lands on the
wrong shard at least shows the wrong mailbox visibly; a JMAP client would
silently synchronise an empty account and write into the wrong store. A
multi-valued shard attribute is always an error (503).

## Placement And Affinity

JMAP uses the shared placement service, so operator user holds, backend pins
for `protocol: jmap`, maintenance, runtime weight, drain, health and active
affinity apply exactly as for the mail protocols. Placement keys are the
tenant and the canonical account, so IMAP, POP3, ManageSieve, LMTP and JMAP
of one account converge on the same `backend_node` while any of them holds the
binding — JMAP backends must therefore share `shard_tag` and `backend_node`
with the other protocol endpoints of the same mailstore.

- **Ordinary requests** open a short request hold for the request's lifetime
  (`jmap.placement.request_lease_ttl`, default 2m). A request that runs longer
  than half the TTL — a large upload, a slow download or API call — refreshes
  the hold every half TTL until it ends, so the binding never lapses under a
  running request. Request holds keep the backend-node binding like other
  holders but reserve no backend capacity and are not listed as sessions (they
  are stored with the non-session holder kind). Control actions do not cut
  ordinary requests; the next request is placed again.
- **Event streams** (`/jmap/eventsource/`) open a counted session lease for
  their whole lifetime. The lease is refreshed every
  `jmap.event_source.heartbeat_interval` (default 30s, at most half of
  `runtime.timeouts.proxy_idle`). A kick, drain or move control action seen at
  a heartbeat, a failed heartbeat, `nauthilus-directorctl users kick`,
  `sessions kill`, a backend drain or maintenance that closes existing
  sessions and a listener hard drain end the stream; the client reconnects
  and is placed again, possibly on a new backend. Event streams appear in `nauthilus-directorctl sessions list` with
  `protocol=jmap`.

A request that cannot be placed (no healthy backend, hold timeout, Redis
failure) is answered 503 with `Retry-After`.

### Operating Costs

Every proxied request, including each `GET /.well-known/jmap`, costs about
three Redis round trips for its hold (placement reads, open, close) plus the
user-hold check, and one more per half TTL for long requests. Event streams
add one heartbeat per `heartbeat_interval`. Nauthilus is contacted only on a
cache miss: once per credential and client address per `auth.cache.ttl`, twice
(introspection and lookup) for Bearer.

## Backend Connections

Backend connections are never shared between frontend connections. Each
frontend connection owns its own backend transports; every backend connection
starts with a PROXY v2 header naming that frontend connection's client address
(when `haproxy.enabled: true`), followed by verified TLS
(`tls.mode: implicit`, `ca_file`, `server_name`). Keep-alive reuse happens
only within one frontend connection, so a backend that trusts PROXY headers
always sees the right client for every request. All backend connections of a
frontend connection are closed when it closes. HTTP/2 is not used towards the
backend, responses are not decompressed and no proxy from the environment is
used.

Mail protocols keep writing PROXY v1; only JMAP writes v2.

## Health Checks

With `health_check.enabled: true`, a JMAP backend is probed with
`GET /jmap/healthz` over HTTPS, preceded by the PROXY header when
`haproxy.enabled` is true, within `director.health.timeout`. Any 2xx answer is
healthy. The probe carries no credentials; JMAP backends need no health
identity or password file, and `deep_check` is not supported.

## Observability

Every request produces one `jmap.request` event: at debug level when it was
proxied successfully, at info level when the director refused it or the backend
failed. Metrics:

- `nauthilus_director_jmap_requests_total`
- `nauthilus_director_jmap_request_duration_seconds` (includes event-stream
  lifetimes)

Labels: `protocol`, `listener`, `backend_pool`, `operation` (`session`, `api`,
`upload`, `download`, `eventsource`, `caldav`, `carddav`, `redirect`, `metadata`,
`health`, `unknown`), `status_class`
(`2xx` … `5xx`, `none` for aborted streams), `result` (authentication outcome:
`authenticated`, `cached`, `missing`, `malformed`, `rejected`,
`account_mismatch`, `insufficient_scope`, `tempfail`, `none`) and `reason_class` (`ok`,
`auth`, `bearer_account_mismatch`, `insufficient_scope`, `routing`, `no_backend`,
`backend_connect`, `timeout`, `size_body_too_large`, `not_found`,
`unsupported`, `control_action`, `canceled`, `unavailable`,
`temporary_failure`). Each request to a service adds an event with the pool of the
service as `backend_pool`. Paths, account names, client addresses and backend
identifiers are never labels. Logs may name the backend identifier and shard
tag, never the account or a credential. Backend PROXY headers are counted in
`nauthilus_director_backend_proxy_protocol_total` like for the other protocols.

## Configuration

```yaml
director:
  listeners:
    jmap:
      protocol: jmap
      service_name: jmap
      network: tcp
      address: "0.0.0.0:8443"
      authority: default
      backend_pool: jmap-default
      proxy_protocol:
        enabled: true
        trusted_cidrs: ["10.0.0.0/8"]
        # HAProxy check-send-proxy health checks send PROXY v2 LOCAL.
        accept_local: true
      tls:
        mode: implicit
        cert: /etc/nauthilus-director/tls/tls.crt
        key: /etc/nauthilus-director/tls/tls.key
        min_tls_version: TLS1.2
      jmap:
        public_base_url: https://mail.example.org
        health_path: /director/healthz
        auth:
          realm: mail.example.org
          basic:
            enabled: true
          bearer:
            enabled: true
            required_resource: https://mail.example.org/
            required_scope: mail:account:read
            account_claim: mail_account
            # audience_resource (default) or introspection_allowlist, which
            # requires the dedicated client below.
            token_binding: audience_resource
            # Optional: a dedicated introspection client for this listener.
            introspection_client:
              client_id: director-jmap-introspection
              auth_method: client_secret_basic
              client_secret_file: /etc/nauthilus-director/jmap-introspection/client-secret
          cache:
            ttl: 30s
            max_entries: 10000
        routing:
          missing_shard: forbidden
        limits:
          max_header_bytes: 65536
          max_request_body_bytes: 10485760
          max_upload_body_bytes: 52428800
        timeouts:
          read_header: 10s
          read: 10m
          idle: 2m
          backend_response_header: 2m
        placement:
          request_lease_ttl: 2m
        event_source:
          heartbeat_interval: 30s

  backend_pools:
    jmap-default:
      protocol: jmap
      selector: rendezvous_hash
      backends: [mailstore-a-jmap]

  backends:
    mailstore-a-jmap:
      protocol: jmap
      shard_tag: mailstore-a
      backend_node: mailstore-a-node-1
      address: "mailstore-a.internal.example:8443"
      weight: 100
      max_connections: 1000
      maintenance: disabled
      haproxy:
        enabled: true
      tls:
        mode: implicit
        ca_file: /etc/nauthilus-director/mailstore-ca.pem
        server_name: mailstore-a.internal.example
        min_tls_version: TLS1.2
      auth:
        mode: none
      health_check:
        enabled: true
        deep_check: false
```

Every `jmap` value shown is the default except `public_base_url`,
`health_path`, `realm` and the bearer block; `jmap: {}` is a valid minimal
block (Basic only, fail-closed routing). The full option reference is in
`nauthilus-director.yaml(5)`, section "JMAP LISTENERS AND BACKENDS".
`max_connections` applies to event streams only, because ordinary requests
reserve no backend capacity.

Validation refuses a JMAP listener without implicit TLS, without any enabled
scheme, with Bearer but without a token binding or scope (an audience or
resource is optional only with `token_binding: introspection_allowlist`), with
`introspection_allowlist` but without `introspection_client.client_id`, with an
`introspection_client` whose credentials do not match its `auth_method` or
that sets credentials without `client_id`, with Basic on an
authority without the password mechanism, and JMAP backends without implicit
TLS, with director-owned backend credentials or with `deep_check`.

## Backend Requirements

- Serve `/.well-known/jmap`, `/jmap/api/`, `/jmap/upload/`, `/jmap/download/`,
  `/jmap/eventsource/` and an unauthenticated `/jmap/healthz` over TLS.
- Advertise the director's public URL in the session resource.
- Verify Basic and Bearer credentials of every request against the same
  Nauthilus, and require the same token audience or resource.
- Accept PROXY v2 from the director's addresses before TLS, and trust
  client addresses only from those peers.
- On a listener with `services`, each product answers 4xx or 503 only when it has
  executed no method, honors `createdIds`, accepts the same credentials as the
  others and keeps idle connections for longer than 30 seconds.
- A service with `shared_types` uses the principal IDs of the primary, and for
  `PushSubscription` its push key and offers the extension
  `https://nauthilus.org/ns/jmap/joined-subscriptions`.
- Optionally refuse accounts that belong to another shard, as defence in depth
  behind the director's own fail-closed routing.

## Limitations

- JMAP over WebSocket (RFC 8887) is not proxied; requests carrying an
  `Upgrade` header are refused with 400.
- No CORS handling: preflight `OPTIONS` requests are answered 405 (401 below `/caldav/`
  and `/carddav/`), so browser
  clients on another origin are not supported.
- No rewriting of session URLs; backends must advertise the public URL.
- Route lookup (`nauthilus-directorctl route lookup --protocol jmap`) uses the
  shared resolver and shows a hash fallback for attributes without a shard,
  although live JMAP traffic is refused under the default `missing_shard`.
- No JMAP-specific trace span; requests are visible in logs and metrics.
- The listener certificate is loaded at start, like for the mail listeners.

## References

- [RFC 8620: The JSON Meta Application Protocol (JMAP)](https://www.rfc-editor.org/rfc/rfc8620.html)
- [RFC 8621: JMAP for Mail](https://www.rfc-editor.org/rfc/rfc8621.html)
- [RFC 8887: JMAP Subprotocol for WebSocket](https://www.rfc-editor.org/rfc/rfc8887.html)
- [RFC 6750: OAuth 2.0 Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750.html)
- [RFC 7662: OAuth 2.0 Token Introspection](https://www.rfc-editor.org/rfc/rfc7662.html)
- [RFC 8707: Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707.html)
