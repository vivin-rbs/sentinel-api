# Changelog

All notable changes to this project are written here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-23

### Added
- Hot reload: `policy.toml` is checked every two seconds and reloaded when it changes. A bad edit is rejected, logged as `reload_failed`, and the old policy stays active.
- Per client rate limits: a client can set `rate_limit_per_minute` in `policy.toml` to override the default.
- Read only web dashboard served by the gateway binary, with login, live events, per client counts and the active policy.
- Prometheus metrics at `/metrics` on the dashboard listener.
- `sentinel-api check-config` validates the whole setup without starting the gateway. `--version` and `--help` also work.
- Clients and their token environment variables are declared in `policy.toml` instead of being hardcoded.
- JSON audit log, one object per line, with new events for oversized bodies and policy reloads.
- Graceful shutdown on Ctrl+C and SIGTERM.
- Configurable `listen_addr`, and `SENTINEL_CONFIG` to choose the config file.
- Dockerfile and compose file, demo scripts, tagged release workflow, Dependabot.
- `docs/THREAT_MODEL.md`, a weekly `cargo audit` workflow, a Windows CI job, and a config smoke test in CI.
- `examples/loadgen.rs`, the load generator behind the benchmark numbers.
- Property tests for path validation, and tests for reload, metrics and the dashboard.

### Changed
- Tokens are held only as SHA-256 digests after startup.
- The README was rewritten with a quick start, configuration table and roadmap.
- **Breaking:** `policy.toml` now needs a `[[clients]]` section, and every permission must refer to a declared client. The dashboard needs `SENTINEL_ADMIN_TOKEN` unless `admin_listen_addr` is removed from `gateway.toml`.

### Fixed
- Rate limiting is applied after authentication and counts denied requests too.

## [0.1.0] - 2026-12-19

First public version: bearer token authentication, exact method and path policy, path validation, fixed upstream, body and response limits, and a local mock upstream for demos.
