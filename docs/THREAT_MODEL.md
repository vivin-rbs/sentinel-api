# Threat model

This document says what SENTINEL-API protects, who it assumes might attack it, what it does about each attack, and what it does not do. It describes version 0.2.0. It is a plain statement of intent and has not been independently reviewed.

## What it is for

A small gateway that sits between callers (apps, scripts, partners) and one upstream API. Each caller has its own token. The gateway forwards a request only when that caller is allowed to make exactly that method and path call.

## Assets

- The upstream API and the data behind it.
- The callers' tokens.
- The policy file, because whoever controls it controls access.
- The audit log and the dashboard, which show who did what.

## Trust boundaries

| Boundary | Trusted? |
| --- | --- |
| The owner who writes `gateway.toml`, `policy.toml` and sets environment variables | Trusted |
| The machine and operating system account running the gateway | Trusted |
| The upstream API | Trusted to be the one the owner configured |
| Callers with a valid token | Trusted only for what the policy lists |
| Anyone who can reach the gateway port without a valid token | Untrusted |
| Anything in a request: path, query, headers, body | Untrusted |

## Attacks considered, and what stops them

| Attack | Defence | Where to see it |
| --- | --- | --- |
| Calling the API with no token or a wrong token | Rejected with 401 before any other work. Tokens are looked up by SHA-256 digest. | `authz_isolation_and_upstream_boundary_are_enforced` |
| One caller using another caller's permissions | The caller's identity comes only from its token, never from the request. Permissions are matched on client, method and exact path. | same test |
| Reaching routes that were not granted (`/v1/users` when only `/v1/status` is allowed) | Default deny. Exact match only, no wildcards or prefixes. | same test |
| Path tricks: `..`, `%2e%2e`, `//`, backslashes, encoded slashes, non ASCII | Rejected with 400 before the policy is consulted. | `path_validation_rejects_ambiguous_forms`, `accepted_paths_never_contain_dangerous_forms` (200,000 random paths) |
| Making the gateway call a different server (SSRF) | The upstream is fixed in `gateway.toml`. The target URL is built from a parsed base URL, never from request text. Plain HTTP is only allowed on loopback. Redirects are not followed. | `upstream_validation_requires_safe_base_url` |
| Leaking the caller's credentials or cookies to the upstream | Only `Content-Type` is forwarded. `Authorization`, cookies, `Host` and forwarding headers are dropped. | `proxy_handler` |
| Guessing tokens by brute force | Tokens must be 32 or more characters. Each client is rate limited, and failed logins appear in the audit log. Unauthenticated requests are not rate limited, see the limits below. | `load_token` |
| Flooding the gateway or upstream from one caller | Per client rate limit, with an optional lower limit per client. | `rate_limiter_*` tests |
| Huge requests or responses exhausting memory | Request bodies over 2 MiB get 413. Upstream responses over 4 MiB are cut off, including chunked ones. Connect timeout 3 s, total timeout 10 s. | `proxy_handler` |
| Log injection through crafted paths | Audit entries are built as JSON, so text is escaped. Paths are cut at 200 characters. Tokens are never logged. | `audit_entries_are_escaped_and_bounded` |
| Script injection into the dashboard | The dashboard shows request data as text only. A strict content security policy blocks inline script. | `dashboard_requires_login_and_serves_safe_assets` |
| Reading the dashboard or metrics without permission | Login required (`SENTINEL_ADMIN_TOKEN`), loopback only by default, read only. | `dashboard_*`, `metrics_endpoint_*` tests |
| A bad policy edit locking everyone out or opening access | A new policy is fully validated first. On any error the old policy stays active and `reload_failed` is logged. | `reload_swaps_good_policy_and_keeps_old_one_on_bad_edits` |
| A policy that names a client that does not exist, duplicate clients, shared tokens | The gateway refuses to start (or to reload). | `policy_validation_*` tests |

## Not covered, on purpose

Please read these before using it for anything that matters.

- **No TLS on the listener.** Run it on loopback or a private network, or put a TLS terminating proxy in front. Tokens and the dashboard login travel in clear text otherwise.
- **Unauthenticated requests are not rate limited.** The limiter is keyed by client name, which needs a valid token. A flood of bad tokens costs the gateway one hash per request. Put a network level limiter in front of a public deployment.
- **The rate limiter is in memory.** It resets on restart and is not shared between instances. Each instance counts for itself.
- **Static bearer tokens.** There is no expiry, rotation, or revocation except editing the environment and restarting. Hot reload covers the policy, not token values.
- **The query string is forwarded unchanged.** Policy matches method and path only, so a caller allowed on `/v1/users` can send any query to it.
- **One upstream.** There is no routing to several backends.
- **The policy file is a trust root.** Anyone who can write it, or the environment, controls access. Protect them with file permissions.
- **Counters in the dashboard and metrics are in memory** and reset on restart. The JSON audit log is the record to keep.
- **Windows is a second class citizen for now.** Reload works by polling the file on every platform. Graceful shutdown handles Ctrl+C everywhere but SIGTERM only on Unix.
- **No independent review.** Treat this as a well tested prototype.

## Reporting problems

See [SECURITY.md](../SECURITY.md).
