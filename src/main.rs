use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, Response, StatusCode},
    routing::{any, get},
};
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env, fs,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
const MIN_TOKEN_LENGTH: usize = 32;

#[derive(Debug, Deserialize)]
struct ApiPermission {
    client: String,
    path: String,
    method: String,
}

/// A caller the gateway knows about. The token itself lives in an environment
/// variable, never in a config file.
#[derive(Debug, Deserialize)]
struct ClientConfig {
    name: String,
    token_env: String,
}

#[derive(Debug, Deserialize)]
struct Policy {
    #[serde(default)]
    clients: Vec<ClientConfig>,
    permissions: Vec<ApiPermission>,
}

type TokenHash = [u8; 32];

/// Tokens are looked up by their SHA-256 digest, so the raw token is never kept in
/// memory after startup and lookups do not compare caller input to a secret directly.
fn hash_token(token: &str) -> TokenHash {
    Sha256::digest(token.as_bytes()).into()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

const MAX_LOGGED_PATH_CHARS: usize = 200;

/// One audit record. Built with serde_json so caller controlled text is always
/// escaped. Tokens are never passed in here.
fn audit_entry(event: &str, client: Option<&str>, method: &str, path: &str) -> serde_json::Value {
    let path: String = path.chars().take(MAX_LOGGED_PATH_CHARS).collect();
    serde_json::json!({
        "ts": now_secs(),
        "event": event,
        "client": client,
        "method": method,
        "path": path,
    })
}

fn audit(event: &str, client: Option<&str>, method: &str, path: &str) {
    println!("{}", audit_entry(event, client, method, path));
}

const DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 60;
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8080";

fn default_rate_limit() -> u32 {
    DEFAULT_RATE_LIMIT_PER_MINUTE
}

fn default_listen_addr() -> String {
    DEFAULT_LISTEN_ADDR.to_owned()
}

#[derive(Debug, Deserialize)]
struct GatewayConfig {
    upstream_base_url: String,
    policy_file: String,
    // Maximum requests per client per minute. Counts allowed and denied requests.
    #[serde(default = "default_rate_limit")]
    rate_limit_per_minute: u32,
    // Address the gateway listens on. Keep it on loopback unless the upstream is private.
    #[serde(default = "default_listen_addr")]
    listen_addr: String,
}

/// Fixed-window limiter keyed by authenticated client name.
struct RateLimiter {
    limit: u32,
    window: Duration,
    clients: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit,
            window,
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Returns true when the request fits inside the client's current window.
    fn allow(&self, client: &str) -> bool {
        let mut clients = self
            .clients
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        let entry = clients.entry(client.to_owned()).or_insert((now, 0));

        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.limit {
            return false;
        }

        entry.1 += 1;
        true
    }
}

#[derive(Clone)]
struct AppState {
    policy: Arc<Policy>,
    // Tokens are loaded from server environment variables and never logged.
    clients_by_token: Arc<HashMap<TokenHash, String>>,
    upstream_base_url: reqwest::Url,
    http_client: reqwest::Client,
    rate_limiter: Arc<RateLimiter>,
}

fn response(status: StatusCode, message: impl Into<String>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Body::from(message.into()))
        .expect("static response is valid")
}

fn is_safe_api_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains("//")
        && !path.contains('%')
        && !path.contains('\\')
        && !path.contains('?')
        && !path.contains('#')
        && path.is_ascii()
        && !path
            .chars()
            .any(|character| character.is_ascii_control() || character == ' ')
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

fn validate_policy(policy: &Policy) -> Result<(), String> {
    if policy.clients.is_empty() {
        return Err("policy must define at least one [[clients]] entry".to_owned());
    }
    let mut seen_clients = std::collections::HashSet::new();
    for client in &policy.clients {
        if client.name.trim().is_empty() || client.token_env.trim().is_empty() {
            return Err("every client needs a name and a token_env".to_owned());
        }
        if !seen_clients.insert(client.name.as_str()) {
            return Err(format!("client {:?} is defined twice", client.name));
        }
    }

    if policy.permissions.is_empty() {
        return Err("policy must contain at least one permission".to_owned());
    }

    for (index, permission) in policy.permissions.iter().enumerate() {
        if permission.client.trim().is_empty() {
            return Err(format!("permission {} has an empty client name", index + 1));
        }
        if !seen_clients.contains(permission.client.as_str()) {
            return Err(format!(
                "permission {} refers to unknown client {:?}",
                index + 1,
                permission.client
            ));
        }
        if !is_safe_api_path(&permission.path) {
            return Err(format!(
                "permission {} has an unsafe path: {:?}",
                index + 1,
                permission.path
            ));
        }
        if !matches!(
            permission.method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        ) {
            return Err(format!(
                "permission {} has an unsupported method: {:?}",
                index + 1,
                permission.method
            ));
        }
    }

    Ok(())
}

fn parse_upstream_base_url(raw: &str) -> Result<reqwest::Url, String> {
    let url =
        reqwest::Url::parse(raw).map_err(|error| format!("invalid upstream_base_url: {error}"))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err("upstream URL must use HTTP or HTTPS".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("upstream URL must not contain embedded credentials".to_owned());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(
            "upstream_base_url must contain only scheme, host, and optional port".to_owned(),
        );
    }
    let host = url.host_str().unwrap_or_default();
    let is_loopback_host =
        host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1";
    if url.scheme() == "http" && !is_loopback_host {
        return Err(
            "plain HTTP is allowed only for loopback development; use HTTPS for remote upstreams"
                .to_owned(),
        );
    }

    Ok(url)
}

fn load_token(
    env_name: &str,
    client_name: &str,
    clients_by_token: &mut HashMap<TokenHash, String>,
) -> Result<(), String> {
    let token = env::var(env_name)
        .map_err(|_| format!("required environment variable {env_name} is not set"))?;

    if token.len() < MIN_TOKEN_LENGTH {
        return Err(format!(
            "token in {env_name} must be at least {MIN_TOKEN_LENGTH} bytes"
        ));
    }
    if !token.is_ascii() || token.chars().any(char::is_whitespace) {
        return Err(format!(
            "token in {env_name} must be ASCII without whitespace"
        ));
    }
    let token_hash = hash_token(&token);
    if clients_by_token.contains_key(&token_hash) {
        return Err("each client must have a unique token".to_owned());
    }

    clients_by_token.insert(token_hash, client_name.to_owned());
    Ok(())
}

async fn proxy_handler(State(state): State<AppState>, request: Request<Body>) -> Response<Body> {
    let (parts, body) = request.into_parts();

    // 1. Authenticate. The request never chooses its own client identity.
    let authorization = parts
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());

    let supplied_token = authorization.and_then(|value| {
        let (scheme, token) = value.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty() {
            Some(token)
        } else {
            None
        }
    });

    let method = parts.method.as_str();

    let client_name =
        match supplied_token.and_then(|token| state.clients_by_token.get(&hash_token(token))) {
            Some(client) => client,
            None => {
                audit("unauthorized", None, method, parts.uri.path());
                return response(StatusCode::UNAUTHORIZED, "Unauthorized");
            }
        };

    // Rate limit per authenticated client, before any other work is done.
    if !state.rate_limiter.allow(client_name) {
        audit("rate_limited", Some(client_name), method, parts.uri.path());
        return response(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    // 2. Derive the API path from the gateway route and reject ambiguous forms.
    let Some(api_path) = parts.uri.path().strip_prefix("/proxy") else {
        audit("unknown_route", Some(client_name), method, parts.uri.path());
        return response(StatusCode::NOT_FOUND, "Unknown gateway route");
    };

    if !is_safe_api_path(api_path) {
        audit("bad_path", Some(client_name), method, api_path);
        return response(StatusCode::BAD_REQUEST, "Unsafe or ambiguous API path");
    }

    // 3. Exact match: authenticated identity + HTTP method + normalized-safe path.
    let permitted = state.policy.permissions.iter().any(|permission| {
        permission.client.as_str() == client_name.as_str()
            && permission.method == method
            && permission.path == api_path
    });

    if !permitted {
        audit("deny", Some(client_name), method, api_path);
        return response(StatusCode::FORBIDDEN, "Blocked by SENTINEL-API policy");
    }

    // 4. Enforce request-body limit before forwarding.
    let body_bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body exceeds the 2 MiB limit",
            );
        }
    };

    // 5. The upstream comes only from owner configuration, never caller input.
    // Build the target from a parsed base URL instead of concatenating a raw URL.
    let mut upstream_url = state.upstream_base_url.clone();
    upstream_url.set_path(api_path);
    upstream_url.set_query(parts.uri.query());

    let mut outgoing = state
        .http_client
        .request(parts.method.clone(), upstream_url)
        .body(body_bytes);

    // Forward only the request content type. Do not forward client credentials,
    // Host, cookies, forwarding headers, or other caller-controlled headers.
    if let Some(content_type) = parts.headers.get("content-type") {
        outgoing = outgoing.header("content-type", content_type);
    }

    audit("allow", Some(client_name), method, api_path);

    let upstream = match outgoing.send().await {
        Ok(result) => result,
        Err(error) => {
            eprintln!("[UPSTREAM ERROR] request failed: {error}");
            audit("upstream_error", Some(client_name), method, api_path);
            return response(StatusCode::BAD_GATEWAY, "Upstream request failed");
        }
    };

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();

    // Bound upstream responses too; chunked responses cannot bypass this limit.
    let mut stream = upstream.bytes_stream();
    let mut response_bytes = Vec::new();

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(chunk) => chunk,
            Err(_) => return response(StatusCode::BAD_GATEWAY, "Could not read upstream response"),
        };

        if response_bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
            return response(
                StatusCode::BAD_GATEWAY,
                "Upstream response exceeds the 4 MiB limit",
            );
        }

        response_bytes.extend_from_slice(&chunk);
    }

    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .body(Body::from(response_bytes))
        .expect("validated upstream status and content type produce a valid response")
}

// Local-only mock upstream for deterministic portfolio demos.
async fn mock_status(State(hits): State<Arc<AtomicUsize>>) -> axum::Json<serde_json::Value> {
    let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
    eprintln!("[MOCK UPSTREAM] GET /v1/status reached (request #{count})");
    axum::Json(serde_json::json!({"status": "healthy", "service": "mock-api"}))
}

async fn mock_users(State(hits): State<Arc<AtomicUsize>>) -> axum::Json<serde_json::Value> {
    let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
    eprintln!("[MOCK UPSTREAM] GET /v1/users reached (request #{count})");
    axum::Json(serde_json::json!({"users": ["demo-user"]}))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // SENTINEL_CONFIG lets containers and services point at their own config file.
    let config_path = env::var("SENTINEL_CONFIG").unwrap_or_else(|_| "gateway.toml".to_owned());
    let config_text = fs::read_to_string(&config_path)?;
    let config: GatewayConfig = toml::from_str(&config_text)?;
    let upstream_base_url = parse_upstream_base_url(&config.upstream_base_url)
        .unwrap_or_else(|error| panic!("Invalid upstream configuration: {error}"));

    let policy_text = fs::read_to_string(&config.policy_file)?;
    let policy: Policy = toml::from_str(&policy_text)?;
    validate_policy(&policy)
        .unwrap_or_else(|error| panic!("Invalid policy configuration: {error}"));

    let mut clients_by_token = HashMap::new();
    for client in &policy.clients {
        load_token(&client.token_env, &client.name, &mut clients_by_token)
            .unwrap_or_else(|error| panic!("Invalid token for client {}: {error}", client.name));
    }

    if config.rate_limit_per_minute == 0 {
        panic!("Invalid configuration: rate_limit_per_minute must be at least 1");
    }

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()?;

    // Start the mock only for the repository's local demo destination.
    // For other owner-configured HTTPS upstreams, no mock listener is opened.
    if upstream_base_url.scheme() == "http"
        && upstream_base_url.host_str() == Some("127.0.0.1")
        && upstream_base_url.port_or_known_default() == Some(9001)
    {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:9001").await?;
        let mock_app = Router::new()
            .route("/v1/status", get(mock_status))
            .route("/v1/users", get(mock_users))
            .with_state(upstream_hits);

        tokio::spawn(async move {
            eprintln!("[MOCK UPSTREAM] Listening on 127.0.0.1:9001 (local demo only)");
            if let Err(error) = axum::serve(mock_listener, mock_app).await {
                eprintln!("[MOCK SERVER ERROR] {error}");
            }
        });
    }

    let state = AppState {
        policy: Arc::new(policy),
        clients_by_token: Arc::new(clients_by_token),
        upstream_base_url,
        http_client,
        rate_limiter: Arc::new(RateLimiter::new(
            config.rate_limit_per_minute,
            Duration::from_secs(60),
        )),
    };

    let gateway_listener = tokio::net::TcpListener::bind(&config.listen_addr).await?;
    let address: SocketAddr = gateway_listener.local_addr()?;
    let gateway_app = Router::new()
        .route("/proxy/{*path}", any(proxy_handler))
        .with_state(state);

    println!(
        "{}",
        serde_json::json!({"ts": now_secs(), "event": "listening", "addr": address.to_string()})
    );
    axum::serve(gateway_listener, gateway_app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    println!(
        "{}",
        serde_json::json!({"ts": now_secs(), "event": "shutdown"})
    );
    Ok(())
}

/// Resolves on Ctrl+C or SIGTERM so in flight requests can finish before exit.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn counted_upstream(
        State(hits): State<Arc<AtomicUsize>>,
    ) -> axum::Json<serde_json::Value> {
        hits.fetch_add(1, Ordering::SeqCst);
        axum::Json(serde_json::json!({"result": "reached-upstream"}))
    }

    #[tokio::test]
    async fn authz_isolation_and_upstream_boundary_are_enforced() {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let mock_app = Router::new()
            .route("/v1/status", any(counted_upstream))
            .route("/v1/users", any(counted_upstream))
            .with_state(upstream_hits.clone());

        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test upstream");
        let mock_address = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(mock_listener, mock_app)
                .await
                .expect("test upstream server");
        });

        let demo_token = "test-demo-token-for-unit-tests-2026";
        let billing_token = "test-billing-token-for-unit-tests-2026";
        let clients_by_token = HashMap::from([
            (hash_token(demo_token), "demo-app".to_owned()),
            (hash_token(billing_token), "billing-app".to_owned()),
        ]);
        let policy = Policy {
            clients: vec![],
            permissions: vec![
                ApiPermission {
                    client: "demo-app".to_owned(),
                    path: "/v1/status".to_owned(),
                    method: "GET".to_owned(),
                },
                ApiPermission {
                    client: "billing-app".to_owned(),
                    path: "/v1/users".to_owned(),
                    method: "GET".to_owned(),
                },
            ],
        };
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let state = AppState {
            policy: Arc::new(policy),
            clients_by_token: Arc::new(clients_by_token),
            upstream_base_url: reqwest::Url::parse(&format!("http://{mock_address}")).unwrap(),
            http_client,
            rate_limiter: Arc::new(RateLimiter::new(1000, Duration::from_secs(60))),
        };

        let gateway_app = Router::new()
            .route("/proxy/{*path}", any(proxy_handler))
            .with_state(state);
        let gateway_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test gateway");
        let gateway_address = gateway_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(gateway_listener, gateway_app)
                .await
                .expect("test gateway server");
        });

        let client = reqwest::Client::new();
        let gateway_url = format!("http://{gateway_address}");

        // Allowed request passes through.
        let result = client
            .get(format!("{gateway_url}/proxy/v1/status"))
            .bearer_auth(demo_token)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // Cross-client access is denied without touching the upstream.
        let result = client
            .get(format!("{gateway_url}/proxy/v1/users"))
            .bearer_auth(demo_token)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        let result = client
            .get(format!("{gateway_url}/proxy/v1/status"))
            .bearer_auth(billing_token)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // Wrong method, missing token, invalid token, and unknown route all fail closed.
        let result = client
            .post(format!("{gateway_url}/proxy/v1/users"))
            .bearer_auth(demo_token)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        let result = client
            .get(format!("{gateway_url}/proxy/v1/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        let result = client
            .get(format!("{gateway_url}/proxy/v1/status"))
            .bearer_auth("definitely-not-a-valid-token")
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        let result = client
            .get(format!("{gateway_url}/proxy/v1/admin"))
            .bearer_auth(demo_token)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // Percent-encoded paths are rejected to avoid ambiguous normalization.
        let result = client
            .get(format!("{gateway_url}/proxy/v1/%2Fstatus"))
            .bearer_auth(demo_token)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::BAD_REQUEST);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // billing-app's explicitly permitted route passes through.
        let result = client
            .get(format!("{gateway_url}/proxy/v1/users"))
            .bearer_auth(billing_token)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn rate_limiter_blocks_after_limit_and_isolates_clients() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));

        assert!(limiter.allow("demo-app"));
        assert!(limiter.allow("demo-app"));
        assert!(!limiter.allow("demo-app"));

        // Another client has its own budget.
        assert!(limiter.allow("billing-app"));
    }

    #[test]
    fn rate_limiter_resets_after_window() {
        let limiter = RateLimiter::new(1, Duration::from_millis(50));

        assert!(limiter.allow("demo-app"));
        assert!(!limiter.allow("demo-app"));
        std::thread::sleep(Duration::from_millis(80));
        assert!(limiter.allow("demo-app"));
    }

    fn client(name: &str, token_env: &str) -> ClientConfig {
        ClientConfig {
            name: name.to_owned(),
            token_env: token_env.to_owned(),
        }
    }

    fn permission(client: &str) -> ApiPermission {
        ApiPermission {
            client: client.to_owned(),
            path: "/v1/status".to_owned(),
            method: "GET".to_owned(),
        }
    }

    #[test]
    fn policy_validation_checks_clients() {
        let good = Policy {
            clients: vec![client("demo-app", "DEMO_TOKEN")],
            permissions: vec![permission("demo-app")],
        };
        assert!(validate_policy(&good).is_ok());

        let no_clients = Policy {
            clients: vec![],
            permissions: vec![permission("demo-app")],
        };
        assert!(validate_policy(&no_clients).is_err());

        let unknown_client = Policy {
            clients: vec![client("demo-app", "DEMO_TOKEN")],
            permissions: vec![permission("someone-else")],
        };
        assert!(validate_policy(&unknown_client).is_err());

        let duplicate = Policy {
            clients: vec![client("demo-app", "A"), client("demo-app", "B")],
            permissions: vec![permission("demo-app")],
        };
        assert!(validate_policy(&duplicate).is_err());
    }

    #[test]
    fn token_hashes_differ_and_are_stable() {
        assert_eq!(hash_token("same-token"), hash_token("same-token"));
        assert_ne!(hash_token("token-one"), hash_token("token-two"));
    }

    #[test]
    fn audit_entries_are_escaped_and_bounded() {
        let long_path = format!("/{}", "a".repeat(1000));
        let entry = audit_entry("deny", Some("demo-app"), "GET", &long_path);
        assert_eq!(entry["event"], "deny");
        assert_eq!(entry["client"], "demo-app");
        assert_eq!(
            entry["path"].as_str().unwrap().chars().count(),
            MAX_LOGGED_PATH_CHARS
        );

        let nasty = audit_entry("unauthorized", None, "GET", "/x\"\n{\"event\":\"allow\"}");
        assert!(nasty["client"].is_null());
        // The whole record is one JSON line, so injected text cannot forge a second entry.
        assert!(!nasty.to_string().contains('\n'));
    }

    #[test]
    fn accepted_paths_never_contain_dangerous_forms() {
        // Deterministic pseudo random strings built from the characters that matter.
        let alphabet: Vec<char> = "/./%\\ ?#a1-_\u{7f}\u{e9}".chars().collect();
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut accepted = 0;

        for _ in 0..200_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;

            let length = (state % 12) as usize + 1;
            let mut candidate = String::from("/");
            let mut bits = state;
            for _ in 0..length {
                candidate.push(alphabet[(bits % alphabet.len() as u64) as usize]);
                bits = bits.rotate_right(5) ^ state;
            }

            if is_safe_api_path(&candidate) {
                accepted += 1;
                assert!(!candidate.contains("//"), "{candidate:?}");
                assert!(!candidate.contains('%'), "{candidate:?}");
                assert!(!candidate.contains('\\'), "{candidate:?}");
                assert!(
                    !candidate.contains('?') && !candidate.contains('#'),
                    "{candidate:?}"
                );
                assert!(candidate.is_ascii(), "{candidate:?}");
                assert!(
                    !candidate
                        .split('/')
                        .any(|segment| segment == "." || segment == ".."),
                    "{candidate:?}"
                );
            }
        }

        assert!(
            accepted > 0,
            "the generator should produce some valid paths"
        );
    }

    #[test]
    fn path_validation_rejects_ambiguous_forms() {
        assert!(is_safe_api_path("/v1/status"));
        assert!(!is_safe_api_path("/v1/%2e%2e/admin"));
        assert!(!is_safe_api_path("/v1/../admin"));
        assert!(!is_safe_api_path("//v1/status"));
        assert!(!is_safe_api_path("/v1\\status"));
    }

    #[test]
    fn upstream_validation_requires_safe_base_url() {
        assert!(parse_upstream_base_url("http://127.0.0.1:9001").is_ok());
        assert!(parse_upstream_base_url("https://api.example.com").is_ok());
        assert!(parse_upstream_base_url("http://api.example.com").is_err());
        assert!(parse_upstream_base_url("http://user:password@127.0.0.1:9001").is_err());
        assert!(parse_upstream_base_url("http://127.0.0.1:9001/base?x=1").is_err());
    }
}
