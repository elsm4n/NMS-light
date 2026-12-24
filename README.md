# Rust NMS

This application foundation provides an Axum bootstrap, PostgreSQL integration and migrations, JWT/RBAC login, health checks, device inventory CRUD, and ICMP-based CIDR discovery with an allowlist and concurrency limits. The periodic polling worker checks ICMP, per-device configured TCP ports, the legacy SSH port when SSH credentials are available, and SNMP v2c/v3 when configured. Device status, metrics, alert transitions, and a transactional outbox are stored in PostgreSQL/TimescaleDB. Device status and alert transitions are available through an authenticated WebSocket.

## Requirements

- Rust 1.94 or later
- PostgreSQL 17 with TimescaleDB 2.x installed and the `timescaledb` extension available
- `DATABASE_URL` to validate SQLx queries at compile time, or offline `.sqlx` metadata generated with `cargo sqlx prepare`

## Quick install (Ubuntu)

On Ubuntu 22.04 or 24.04, run this from an interactive terminal after the installer is available on `main`:

```sh
curl -fsSL https://raw.githubusercontent.com/elsm4n/NMS-light/main/scripts/install-ubuntu.sh | bash
```

The installer asks for the initial admin email and password, requests `sudo` when needed, installs PostgreSQL 17 and TimescaleDB, builds the app against a temporary migrated database for SQLx checks, then installs and starts a `systemd` service. The API listens only on `127.0.0.1:8080`; discovery stays disabled. It refuses to overwrite an existing app installation or PostgreSQL 17 cluster. This is a development/single-server setup, not a substitute for production backups, TLS/reverse proxy, or high availability.

## Configuration

Copy `.env.example` to `.env`, then set `NMS_DATABASE_URL`, `NMS_JWT_SECRET` (at least 32 bytes), and `NMS_CREDENTIAL_KEY_HEX` (exactly 32 bytes represented by 64 hexadecimal characters). Do not commit `.env` or use example values as secrets. When rotating encryption keys, supply previous 32-byte hex keys via `NMS_CREDENTIAL_LEGACY_KEYS_HEX` (comma-separated, read-only decryption fallback while new writes use `NMS_CREDENTIAL_KEY_HEX`). Cross-origin browser access is disabled by default; set `NMS_CORS_ALLOWED_ORIGINS` to a comma-separated list of explicit `http(s)` origins (wildcard `*` is rejected) when serving a separate frontend, and tune the global HTTP request timeout via `NMS_HTTP_REQUEST_TIMEOUT_SECONDS` (1–300; default 30s, excluding `/api/v1/ws` WebSocket upgrades).

On the first startup, when the `users` table is empty, set `NMS_BOOTSTRAP_ADMIN_EMAIL` and `NMS_BOOTSTRAP_ADMIN_PASSWORD` (at least 16 characters). The admin account is created only if no users exist; the bootstrap variables can be removed afterward. The application runs embedded migrations at startup, including creation of the TimescaleDB hypertable.

Discovery is disabled by default. To enable it, set `NMS_DISCOVERY_CIDRS` to a comma-separated list of CIDRs covering only networks you manage. `NMS_MAX_PROBE_CONCURRENCY` sets the global concurrency limit for live polling probes (1–512; default 32), `NMS_DISCOVERY_MAX_CONCURRENCY` sets a separate concurrency quota for discovery scans (1–64; defaults to `clamp(NMS_MAX_PROBE_CONCURRENCY / 2, 1, 16)`) so scans never starve live monitoring, and `NMS_DB_MAX_CONNECTIONS` optionally overrides the PostgreSQL pool size (1–512; defaults to `clamp(NMS_MAX_PROBE_CONCURRENCY + 8, 20, 100)`). Webhook delivery concurrency and retry limits can be tuned with `NMS_WEBHOOK_MAX_CONCURRENCY` (1–64; default 8) and `NMS_WEBHOOK_MAX_ATTEMPTS` (1–100; default 10). The scheduler checks active devices on a 1-second tick with per-device jitter and exponential persistence-failure backoff; ICMP probes share cached IPv4/IPv6 clients, TCP ports per device run with bounded concurrency, and optional SNMP MIB walks use isolated per-group timeouts with cached interface metadata. On shutdown, the scheduler stops starting new work and cancels active probes promptly.

### Data compression, retention, and storage sizing

By default, no compression or deletion policy is installed so historical data is never removed silently. To control long-term disk growth, explicitly opt in using these environment variables (valid range `0–3650` days; leaving a variable unset leaves existing database policies untouched, and setting `0` explicitly removes/disables that policy):

- `NMS_METRICS_COMPRESS_AFTER_DAYS` — enables TimescaleDB native compression on `public.metrics` (`segmentby = 'device_id, metric_name, series_key'`, `orderby = 'observed_at DESC'`) and manages the compression policy idempotently on startup. When both are active, this must be smaller than `NMS_METRICS_RETENTION_DAYS`.
- `NMS_METRICS_RETENTION_DAYS` — manages TimescaleDB `add_retention_policy` / `remove_retention_policy` on `public.metrics` idempotently on startup, dropping whole expired chunks automatically.
- `NMS_OUTBOX_RETENTION_DAYS` — enables hourly batched pruning of `notification_outbox` rows in terminal states (`delivered` and `dead_letter`) older than the threshold; `pending`, `delivering`, and `failed` rows are never deleted.
- `NMS_ALERT_EVENTS_RETENTION_DAYS` — enables hourly batched pruning of old `alert_events` rows that are no longer referenced by any `notification_outbox` row (outbox pruning runs first so expired audit chains clean up safely without foreign-key conflicts).

Approximate `metrics` storage estimates at a 30-second polling interval (~300 bytes/row raw including B-tree indexes; ~10× smaller after TimescaleDB compression):

| Deployment profile (30s poll) | Series / device | 50 devices (30d raw / compressed) | 500 devices (30d raw / compressed) |
|---|---:|---:|---:|
| Servers / routers (ICMP + TCP + SNMP scalar) | ~8 | ~10 GB / ~1 GB | ~105 GB / ~10 GB |
| 48-port switches (scalar + 48× in/out bps) | ~104 | ~135 GB / ~12–15 GB | ~1.35 TB / ~120–150 GB |

**Backup recommendation:** Enabling `NMS_METRICS_RETENTION_DAYS`, `NMS_OUTBOX_RETENTION_DAYS`, or `NMS_ALERT_EVENTS_RETENTION_DAYS` permanently deletes expired data. Establish and test regular PostgreSQL backups (`pg_dump` for smaller deployments, or `pg_basebackup` with WAL archiving / point-in-time recovery or storage snapshots for larger deployments) before turning on destructive retention.

## Build and run

### Local PostgreSQL 17 + TimescaleDB 2.x (Docker Compose)

Start a local database container with persistent volume and healthcheck:

```sh
docker compose up -d
```

The default connection string is `postgresql://nms_user:nms_dev_password@127.0.0.1:5432/rust_nms` (override via `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`).

### Offline checks and unit tests (no database required)

Committed `.sqlx/` query metadata lets you type-check, lint, and run all unit tests without a running PostgreSQL server:

```sh
SQLX_OFFLINE=true cargo check --all-targets
SQLX_OFFLINE=true cargo clippy --all-targets -- -D warnings
SQLX_OFFLINE=true cargo test --lib
```

Whenever you add or modify SQLx compile-time queries (`query!`/`query_as!`/`query_scalar!`), regenerate `.sqlx/` against a migrated PostgreSQL 17 + TimescaleDB database (`cargo sqlx prepare -- --all-targets` or `SQLX_OFFLINE_DIR="$PWD/.sqlx" DATABASE_URL="$NMS_DATABASE_URL" cargo check --all-targets`).

### Running the service and integration/E2E tests

```sh
DATABASE_URL="$NMS_DATABASE_URL" cargo check --all-targets
DATABASE_URL="$NMS_DATABASE_URL" cargo test --lib
DATABASE_URL="$NMS_DATABASE_URL" cargo run
```

Integration and E2E suites in `tests/` (including `e2e_http_ws_integration`, `crud_rbac_lifecycle_integration`, `read_apis_integration`, `data_retention_integration`, `snmp_and_wildcard_alerts_integration`, and `metrics_chunk_boundary`) run against PostgreSQL 17 + TimescaleDB 2.x via `cargo test --test <name> -- --ignored` and are executed automatically in `.github/workflows/ci.yml`.

The listener binds to `127.0.0.1:8080` by default; set `NMS_LISTEN_ADDR` if deployment requires a different bind address. The readiness endpoint fails if the database is unreachable.

## Current endpoints

- `GET /health/live` — process liveness.
- `GET /health/ready` — database connectivity readiness.
- `POST /api/v1/auth/login` — JSON login `{ "email": "...", "password": "..." }`; returns an HS256 JWT valid for 15 minutes.
- `POST /api/v1/auth/change-password` — authenticated self-service password change `{ "current_password": "...", "new_password": "..." }` (minimum 16 characters).
- `POST /api/v1/auth/ws-ticket` — exchanges a valid JWT for a one-time WebSocket ticket valid for 30 seconds.
- `GET /api/v1/users`, `POST /api/v1/users`, and `PATCH /api/v1/users/{id}` — admin-only user management (paginated list, create account with `admin`/`operator`/`viewer` role, update role/active flag/password; refuses to deactivate or demote the last active admin).
- `POST /api/v1/discovery/scans` — starts an asynchronous ICMP discovery scan for a CIDR entirely within the allowlist, for example `{ "cidr": "192.168.1.0/24" }`; admin/operator only, with a maximum of 1,024 addresses per scan and an isolated discovery concurrency semaphore. Returns `202 Accepted` with a job `id` immediately; reachable hosts are added as new devices of type `other` without overwriting existing active inventory (soft-deleted IPs may be re-discovered). Poll `GET /api/v1/discovery/scans/{id}` for status and results.
- `GET /api/v1/devices?page=1&per_page=50` — paginated device list supporting optional `status`, `group_name`, `device_type`, `is_enabled`, and `q` (case-insensitive substring match across IP, hostname, `sys_name`, vendor, location, and group) filters.
- `GET /api/v1/devices/{id}` — device details including non-secret metadata (`sys_name`, `sys_descr`, `consecutive_failures`, `snmp_version`, `snmp_port`, `ssh_port`) without returning ciphertext or secrets.
- `GET /api/v1/devices/{id}/metrics` — query raw samples or TimescaleDB `time_bucket` rollups (`avg`, `min`, `max`, `sample_count`) for an active device. Accepts `metric_name` (required), optional `series_key`, `start_at`/`end_at` (defaults to the last 1 hour, max window 31 days), optional `bucket_seconds` (`1–86400`), and `limit` (`1–5000`, default `1000`).
- `GET /api/v1/devices/{id}/series` — list active `(metric_name, series_key)` series for a device with the latest value, timestamp, unit, and labels (including `ifName`/`ifDescr` for SNMP interfaces). Accepts optional `metric_name` and `since` filters.
- `POST /api/v1/devices` — create a device. The optional `tcp_probe_ports` field accepts up to 32 unique ports (1–65535), for example `[22, 80, 443]`.
- `PUT /api/v1/devices/{id}` — replace the full device representation; omitted credentials are removed. For `tcp_probe_ports` specifically, omitting the field preserves the existing list; send `[]` to remove all additional TCP ports.
- `PATCH /api/v1/devices/{id}` — partially update non-credential fields (`ip_address`, `hostname`, `vendor`, `device_type`, `location`, `group_name`, `is_enabled`, `poll_interval_seconds`, `probe_timeout_ms`, `tcp_probe_ports`, `snmp_port`, `ssh_port`) without touching stored SNMP/SSH credentials.
- `DELETE /api/v1/devices/{id}` — soft-delete a device, disabling it without deleting its history and freeing its active IP address for reuse.
- `POST /api/v1/devices/{id}/restore` — re-activate a soft-deleted device if its IP address is not already in use by another active device.
- `GET /api/v1/alerts/rules`, `GET /api/v1/alerts/rules/{id}`, `POST /api/v1/alerts/rules`, `PUT /api/v1/alerts/rules/{id}`, and `DELETE /api/v1/alerts/rules/{id}` — paginated list, detail, create, replace, or soft-delete a rule and its attached `endpoint_ids` (deleting a rule resolves open alerts while preserving `alerts`/`alert_events` history). `PATCH /api/v1/alerts/rules/{id}/enabled` accepts `{ "is_enabled": false }` to disable rule evaluation. Supported metrics: `icmp_reachable`, `icmp_latency_ms`, `tcp_reachable`, `tcp_connect_latency_ms`, `snmp_reachable`, `sys_uptime_seconds`, `snmp_cpu_percent`, `snmp_memory_used_percent`, `snmp_if_in_bps`, and `snmp_if_out_bps`. The optional `series_key` selects a TCP/interface series: TCP accepts `port=<number>`, `*` (wildcard matching all ports), or omitted/`null` (legacy series); interface metrics require `*` (all interfaces), `ifIndex=<index>`, or `ifName=<name>` (stable across `ifIndex` renumbering after reboot), tracking alert state independently per `(rule_id, device_id, series_key)`. Rules also accept `comparison`, warning/critical thresholds, consecutive-failure and recovery-success counts, device selectors, and `endpoint_ids`.
- `POST /api/v1/alerts/preflight` — simulates a draft rule against the history of one device/series (up to 7 days and 500 samples), returning transitions (including `would_notify` / `suppressed_by_cooldown` evaluation), `endpoint_enabled` status and warnings, estimated coverage/gaps, and a preview payload for the selected provider endpoint. This operation is read-only: it does not write alerts/outbox rows, send HTTP requests, perform DNS lookups, or publish WebSocket events, and statically rejects literal IP/`localhost`/`.local`/`.internal` generic webhook targets. Endpoint secrets are omitted or redacted. See the [alert preflight guide](docs/alert-preflight.md).
- `GET /api/v1/alerts` — paginated latest alert-state snapshot; `GET /api/v1/alerts/events` — paginated transition history.
- `GET /api/v1/webhooks`, `POST /api/v1/webhooks`, `PUT /api/v1/webhooks/{id}`, and `DELETE /api/v1/webhooks/{id}` — paginated list, create, replace, or soft-delete notification configuration (`DELETE` returns `409 Conflict` if the endpoint is still attached to an active alert rule; soft-delete preserves outbox audit history). `GET /api/v1/webhooks/deliveries` returns paginated outbox delivery statuses (`pending`, `delivering`, `delivered`, `failed`, `dead_letter`) with optional `status` and `endpoint_id` filters without exposing URLs or tokens. `provider` can be `generic` (default), `telegram`, `slack`, or `discord`: generic uses `url` and an optional `bearer_token`; Telegram uses `bot_token` and `chat_id`; Slack uses an incoming webhook URL like `https://hooks.slack.com/services/...`; Discord uses a URL like `https://discord.com/api/webhooks/{id}/{token}`. `PATCH /api/v1/webhooks/{id}/enabled` accepts `{ "is_enabled": false }`; queued deliveries are held while an endpoint is disabled and resume when it is re-enabled. Connections use HTTPS on port 443, accept only public DNS resolutions, pin the resolved IP addresses, and reject redirects. All provider configuration (including URLs, tokens, and Telegram `chat_id`) is encrypted and never returned by the API. See [provider contracts and official sources](docs/webhook-providers.md).
- `GET /api/v1/ws` — streams `device.status`, `alert.transition`, and `stream.gap` events. For browsers, request a ticket with the bearer JWT, then offer the `cue-events-v1` and `cue-ticket.<ticket>` subprotocols when opening the WebSocket. Tickets are deleted when used. After `stream.gap`, fetch a fresh snapshot through REST.

Send `Authorization: Bearer <token>` on user, device, metric, alert, and webhook routes. All list endpoints use consistent `{ items, page, per_page, total }` pagination (`page >= 1`, `per_page` `1–100`, default `50`). Only admins can manage users; admins and operators can modify inventory, rules, and endpoints; viewers can only read. SNMP/SSH credential fields are encrypted before being written; responses include only the `has_snmp_credentials` and `has_ssh_credentials` booleans.

## Current-stage notes

Polling records `icmp_reachable` and ICMP latency; `tcp_reachable` and connection latency for each `tcp_probe_ports` entry and the legacy SSH port when SSH credentials are available; `snmp_reachable`; `sys_uptime_seconds`; and, when the agent provides the relevant MIBs, `snmp_cpu_percent` (average `hrProcessorLoad`), `snmp_memory_used_percent` (preferring UCD-SNMP-MIB `memTotalReal`/`memAvailReal`/`memBuffer`/`memCached` on Linux Net-SNMP so reclaimable buffers/page cache are excluded, with automatic fallback to `hrStorageTable` RAM rows and explicit `source` / `excludes_buffers_cache` labels), `snmp_if_in_bps`, and `snmp_if_out_bps`. `sysName` and `sysDescr` are stored as device metadata. TCP checks only whether the port connection succeeds; the worker does not perform SSH authentication. TCP series use the identity `port=<number>` and interface series use `ifIndex=<index>`; interface names/descriptions are included as metadata when provided by the agent. Interface rates are calculated from IF-MIB counter deltas per interval, preferring 64-bit `ifHC*Octets` counters when available and falling back to 32-bit `if*Octets` counters. The initial sample does not produce a rate; rates are also skipped when a reboot, `ifCounterDiscontinuityTime` change, counter-width change, or unsafe counter decrease is detected. Counters are stored exactly as decimal text to preserve 64-bit values, and the baseline survives restarts. Failures in optional CPU/RAM/interface walks do not change the base SNMP-reachable status. `up` means all configured probes succeeded, `degraded` means some succeeded, and `down` means none succeeded. Alerts evaluate incoming metrics and apply consecutive-failure and recovery-success rules, then store per-series state, events, and outbox rows atomically with the polling transaction. The dispatcher sends provider-specific notifications concurrently (bounded by `NMS_WEBHOOK_MAX_CONCURRENCY`) through the outbox, resolving public DNS and pinning IPs per request without a proxy or redirects, with timeouts, jittered exponential retries up to 3,600 seconds, and terminal `dead_letter` handling for permanent client errors or exhausted attempts; each message includes an event ID so receivers can deduplicate it. Polling and WebSocket tickets currently support a single service instance; a distributed scheduler is not yet provided.

Notification cooldowns suppress repeat problem notifications (such as rapid flapping) within `cooldown_seconds` of the previous problem notification; escalation (`warning` → `critical`) and recovery (`resolved`) are always notified, and recovery notifications do not reset the cooldown timer so a new outage after a long incident is never silenced. Open alerts escalate monotonically (`warning` → `critical`) without oscillating back to `warning` before full recovery, and disabling a rule or changing its metric/series/selector resolves any open alerts that no longer match.

SNMPv3 privacy `AES` is recommended: `aes128`, `aes192`/`aes256` (Blumenthal key extension), and `aes192c`/`aes256c` (Reeder/Cisco/Net-SNMP key extension) are supported. `des` is available only for legacy interoperability and is vulnerable to brute force; `3des` is also slower and is not recommended for new deployments.

Login and WebSocket ticket creation enforce configurable in-memory sliding-window rate limits (`NMS_AUTH_RATE_LIMIT_WINDOW_SECONDS`, `NMS_LOGIN_RATE_LIMIT_PER_IP`, `NMS_LOGIN_RATE_LIMIT_PER_EMAIL`, and `NMS_WS_TICKET_RATE_LIMIT_PER_USER`) returning `429 Too Many Requests` with `Retry-After`, and cap active WebSocket tickets per user so one account cannot evict another user's tickets. Set `NMS_TRUST_PROXY=true` only when running behind a trusted reverse proxy that sets `X-Real-IP` or appends to `X-Forwarded-For`; on internet-facing deployments, keep reverse-proxy rate limiting as defense in depth. Migrations must run against PostgreSQL with TimescaleDB installed. Compile-time query checks and unit tests do not replace full integration testing on PostgreSQL 17 + TimescaleDB 2.x. Generic, Telegram, Slack, and Discord payloads are supported; direct sends to provider accounts are not covered by the smoke test.
