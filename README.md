# SENTINEL-API

[![CI](https://github.com/vivin-rbs/sentinel-api/actions/workflows/ci.yml/badge.svg)](https://github.com/vivin-rbs/sentinel-api/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org)

**A Rust reverse-proxy API gateway with per-client token authentication and explicit route authorization.**

SENTINEL-API sits in front of an upstream API. Each caller presents a bearer token; the gateway resolves that token to a client identity, checks the client's configured HTTP-method/path permission, and only then forwards the request to an owner-configured upstream.

> **Status:** early open source prototype. It is not production-ready and has not undergone independent security review. Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Why it exists

Vibe-coded and small SaaS applications often place API endpoints behind broad application credentials or expose endpoints without a clear per-client permission boundary. SENTINEL-API explores a simple enforcement layer where access is denied unless the client, method, and path match an explicit policy entry.

## Quick start

You need the Rust stable toolchain, or Docker.

```
git clone https://github.com/vivin-rbs/sentinel-api
cd sentinel-api
export SENTINEL_DEMO_APP_TOKEN=$(openssl rand -hex 32)
export SENTINEL_BILLING_APP_TOKEN=$(openssl rand -hex 32)
export SENTINEL_ADMIN_TOKEN=$(openssl rand -hex 32)   # password for the dashboard
cargo run
```

In a second terminal, run `./demo.sh` (or `./demo.ps1` on Windows). It shows an allowed request (200), a request blocked by policy (403) and a request with no token (401).

With Docker instead:

```
cp .env.example .env     # put three long random tokens in it
docker compose up --build
```

The Docker setup publishes its ports on loopback only.

## Dashboard

![SENTINEL API dashboard](docs/dashboard.png)

Open http://127.0.0.1:8081 while the gateway runs. Your browser will ask for a login: use any username and `SENTINEL_ADMIN_TOKEN` as the password. The page shows allowed, denied, unauthorized and rate limited counts, a row per client, the active policy, and a live feed of recent decisions, refreshed every two seconds.

It is read only and built into the same Rust binary, so there is nothing else to install. It only listens on loopback by default, refuses to start without a strong token, and renders all request data as plain text. Counts are in memory and reset when the gateway restarts. Remove `admin_listen_addr` from `gateway.toml` to turn it off.

## Configuration

`gateway.toml`:

| Key | Default | Meaning |
| --- | --- | --- |
| `upstream_base_url` | required | The one upstream the gateway may call. HTTPS, or plain HTTP on loopback only. |
| `policy_file` | required | Path to the policy file. |
| `rate_limit_per_minute` | `60` | Requests per client per minute. Over the limit gets `429`. |
| `listen_addr` | `127.0.0.1:8080` | Address the gateway listens on. |
| `admin_listen_addr` | unset | Address for the read only dashboard. Needs `SENTINEL_ADMIN_TOKEN`. Leave unset to disable it. |
| `admin_allow_non_loopback` | `false` | Must be `true` to serve the dashboard on a non loopback address (the Docker image does this and publishes the port on loopback only). |

Set `SENTINEL_CONFIG` to use a different config file path.

### Per client limits

A client in `policy.toml` can have its own limit, which replaces the default for that client only:

```toml
[[clients]]
name = "billing-app"
token_env = "SENTINEL_BILLING_APP_TOKEN"
rate_limit_per_minute = 10
```

### Hot reload

The gateway checks `policy.toml` every two seconds. When it changes, the new policy is fully validated and swapped in with no restart and no dropped requests. If the edit is invalid, the old policy stays active and a `reload_failed` event is logged. Token values and `gateway.toml` are read at startup only, so changing those needs a restart.

### Check a config before deploying

```
sentinel-api check-config
```

Validates `gateway.toml`, the policy and the token environment variables without starting the server. It exits with code 1 and one line of explanation if anything is wrong, so it works as a CI step.

## Metrics

`/metrics` on the dashboard listener serves Prometheus text format. It uses the same login as the dashboard (Basic or Bearer with `SENTINEL_ADMIN_TOKEN`).

```yaml
scrape_configs:
  - job_name: sentinel-api
    authorization:
      credentials: "<your SENTINEL_ADMIN_TOKEN>"
    static_configs:
      - targets: ["127.0.0.1:8081"]
```

It reports totals per decision and per client. Counters reset when the gateway restarts, which Prometheus handles as a normal counter reset.

## Benchmarks

Measured with `examples/loadgen.rs` against the mock upstream, release build, on a shared 2 vCPU Intel Xeon at 2.1 GHz where the load generator competed for the same CPUs. Treat these as rough numbers for a small machine, not a promise.

| Case | Requests per second | p50 | p99 |
| --- | --- | --- | --- |
| Upstream directly, 32 connections | 52,365 | 0.58 ms | 1.29 ms |
| Through the gateway, 32 connections | 21,560 | 1.45 ms | 2.53 ms |
| Policy deny, 32 connections | 48,540 | 0.58 ms | 1.72 ms |
| Upstream directly, 1 connection | 17,255 | 0.05 ms | 0.09 ms |
| Through the gateway, 1 connection | 11,058 | 0.09 ms | 0.12 ms |

With one connection the gateway adds about 0.04 ms to a request. At 32 connections the machine is saturated, so the numbers mostly show CPU sharing. Run it yourself (set `rate_limit_per_minute` very high first, or the limiter will answer 429):

```
cargo run --release --example loadgen -- http://127.0.0.1:8080/proxy/v1/status 32 10 <client token>
```

## Architecture

```mermaid
flowchart LR
    A[Client application] -->|Bearer token + request| G[SENTINEL-API / Axum]
    G --> I{Token identifies client?}
    I -->|No| U[401 Unauthorized]
    I -->|Yes| P{Client + method + path allowed?}
    P -->|No| F[403 Forbidden]
    P -->|Yes| H[Fixed configured upstream]
    H --> R[Upstream response]
```

### Current controls

- Clients are declared in `policy.toml`. Each one names an environment variable that holds its token, and tokens are kept in memory only as SHA-256 digests.
- TOML allowlist checks the authenticated identity, exact HTTP method, and exact path.
- Unknown/missing tokens fail with `401`; authenticated but unauthorized requests fail with `403`.
- Percent-encoded paths, backslashes, repeated slashes, dot segments, and other ambiguous path forms are rejected.
- The caller cannot choose the upstream host; it is set in `gateway.toml`.
- Remote upstreams must use HTTPS; plain HTTP is accepted only for loopback development.
- Redirect following is disabled, and HTTP request/response bodies have size limits.
- Caller authorization and other arbitrary request headers are not forwarded to the upstream.
- Per-client fixed-window rate limiting (`rate_limit_per_minute` in `gateway.toml`, default 60). Requests over the limit get `429`. The counter is in memory and per process.
- Automated tests verify the allow/deny behavior and assert that denied requests do not increment the mock upstream's request counter.

## Requirements

- Rust stable toolchain
- Network access the first time Cargo downloads dependencies

## Local demo

The repository includes a mock API bound only to `127.0.0.1:9001` and the gateway bound to `127.0.0.1:8080`. The mock server is for local development, not for production deployment.

Set long, unique development tokens in PowerShell:

```powershell
$env:SENTINEL_DEMO_APP_TOKEN = "sentinel-demo-app-token-2026-9f4e7c2a-unique"
$env:SENTINEL_BILLING_APP_TOKEN = "sentinel-billing-app-token-2026-1a8b5d3c-unique"
cargo run
```

The code requires each token to be at least 32 bytes and unique. These example values are for local demonstration only; generate random credentials for any shared environment.

### Allowed: `demo-app` status route

```powershell
$demo = $env:SENTINEL_DEMO_APP_TOKEN
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8080/proxy/v1/status" `
  -Headers @{ Authorization = "Bearer $demo" }
```

Expected response resembles:

```json
{"status":"healthy","service":"mock-api"}
```

### Denied: `demo-app` attempts billing route

```powershell
try {
  Invoke-RestMethod `
    -Uri "http://127.0.0.1:8080/proxy/v1/users" `
    -Headers @{ Authorization = "Bearer $demo" }
} catch {
  [int]$_.Exception.Response.StatusCode
}
```

Expected: `403`. The gateway should log a `deny` event; the mock upstream should not receive the denied request.

## Verification

Run these before committing changes:

```powershell
cargo fmt --all
cargo check
cargo test
cargo clippy --all-targets -- -D warnings
```

The integration-style test starts a gateway and a counting upstream on ephemeral loopback ports. It checks valid access, cross-client isolation, disallowed methods, missing/invalid tokens, unknown routes, encoded path rejection, and the upstream hit count. Additional unit tests cover path and upstream URL validation.

## Policy example

`policy.toml` declares who the clients are and exactly what each one may call. Tokens never go in this file, only the name of the environment variable that holds them:

```toml
[[clients]]
name = "demo-app"
token_env = "SENTINEL_DEMO_APP_TOKEN"

[[clients]]
name = "billing-app"
token_env = "SENTINEL_BILLING_APP_TOKEN"

[[permissions]]
client = "demo-app"
path = "/v1/status"
method = "GET"

[[permissions]]
client = "billing-app"
path = "/v1/users"
method = "GET"
```

A valid token alone is insufficient. A request must also match one of the authenticated client's entries. The gateway refuses to start if a permission names a client that is not declared, if a client is declared twice, or if two clients share a token.

## Audit log

Every decision is written to stdout as one JSON object per line, so it works with `jq`, Loki, Datadog and similar tools:

```
{"client":"demo-app","event":"allow","method":"GET","path":"/v1/status","ts":1797698905}
{"client":"demo-app","event":"deny","method":"GET","path":"/v1/users","ts":1797698905}
{"client":null,"event":"unauthorized","method":"GET","path":"/proxy/v1/status","ts":1797698905}
```

Events: `listening`, `admin_listening`, `allow`, `deny`, `unauthorized`, `rate_limited`, `bad_path`, `unknown_route`, `upstream_error`, `body_too_large`, `policy_reloaded`, `reload_failed`, `shutdown`. Tokens are never logged, and logged paths are cut at 200 characters. The local mock upstream writes to stderr.

Stop the gateway with Ctrl+C or SIGTERM. It stops accepting connections and lets requests in flight finish.

## Security model and limitations

**Trusted inputs:** `gateway.toml`, `policy.toml`, deployment environment, and the upstream server are administrator-controlled. Protect configuration changes as privileged operations.

**Not yet implemented:** token rotation/revocation without restart, a secure token-provisioning interface, persistent audit storage, rate limit state shared across instances, distributed policy management, TLS termination at the gateway, container hardening, and coverage-guided fuzzing (the path validator has randomized property tests, but no `cargo-fuzz` target yet).

The current policy authorizes on method and path, not query-parameter values. Query strings are passed upstream unchanged; applications whose authorization depends on query parameters need additional policy rules. The example also runs its mock upstream inside the same binary for local convenience. Do not expose this configuration to the public internet or describe the project as production-ready.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is defended against, what is not, and why.

A further deployment requirement is network isolation: if clients can call the upstream directly, they can bypass the gateway. Production upstreams must be private/restricted so application clients reach them only through the intended enforcement point.

## Roadmap

Ideas that would move this toward production use. Each has an issue you can pick up.

- [x] Reload the policy without a restart (token values still need a restart)
- [x] Load clients and tokens from the policy file instead of fixed environment variable names
- [x] Hash stored tokens before lookup
- [x] Structured JSON audit log
- [x] Read only web dashboard
- [x] Prometheus metrics endpoint
- [x] Per client rate limits
- [x] Written threat model and weekly `cargo audit`
- [ ] Policy rules that can match query parameters
- [x] Graceful shutdown
- [x] Randomized property tests for path validation (a `cargo-fuzz` target is still open)

## Contributing

Pull requests and issues are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and report security problems privately as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
