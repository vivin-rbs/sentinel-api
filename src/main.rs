use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, Response, StatusCode},
    routing::{any, get},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    env, fs,
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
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
    // Optional override of the gateway wide rate_limit_per_minute for this client.
    #[serde(default)]
    rate_limit_per_minute: Option<u32>,
}

/// Everything that changes when policy.toml is reloaded. Swapped as one unit, so a
/// request always sees a policy and token table that belong together.
struct Live {
    policy: Policy,
    clients_by_token: HashMap<TokenHash, String>,
}

type SharedLive = Arc<RwLock<Arc<Live>>>;

fn current(live: &SharedLive) -> Arc<Live> {
    live.read()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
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

const MAX_RECENT_EVENTS: usize = 200;

/// In memory counters and a short event history for the dashboard.
#[derive(Default)]
struct Stats {
    recent: VecDeque<serde_json::Value>,
    totals: HashMap<String, u64>,
    by_client: HashMap<String, HashMap<String, u64>>,
}

fn stats() -> &'static Mutex<Stats> {
    static STATS: OnceLock<Mutex<Stats>> = OnceLock::new();
    STATS.get_or_init(|| Mutex::new(Stats::default()))
}

fn record(entry: &serde_json::Value) {
    let mut stats = stats().lock().unwrap_or_else(|error| error.into_inner());
    let event = entry["event"].as_str().unwrap_or("unknown").to_owned();

    *stats.totals.entry(event.clone()).or_insert(0) += 1;
    if let Some(client) = entry["client"].as_str() {
        *stats
            .by_client
            .entry(client.to_owned())
            .or_default()
            .entry(event)
            .or_insert(0) += 1;
    }
    if stats.recent.len() >= MAX_RECENT_EVENTS {
        stats.recent.pop_front();
    }
    stats.recent.push_back(entry.clone());
}

fn audit(event: &str, client: Option<&str>, method: &str, path: &str) {
    let entry = audit_entry(event, client, method, path);
    println!("{entry}");
    record(&entry);
}

// ---- Admin dashboard (read only) -------------------------------------------------

#[derive(Clone)]
struct AdminState {
    live: SharedLive,
    token_hash: TokenHash,
    upstream: String,
    rate_limit_per_minute: u32,
    started: Instant,
}

/// Accepts `Authorization: Basic base64(user:token)` (the browser prompt) or `Bearer <token>`.
fn admin_credentials_ok(header: &str, expected: &TokenHash) -> bool {
    let supplied = if let Some(token) = header.strip_prefix("Bearer ") {
        token.to_owned()
    } else if let Some(encoded) = header.strip_prefix("Basic ") {
        let Ok(bytes) = BASE64.decode(encoded.trim()) else {
            return false;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            return false;
        };
        match text.split_once(':') {
            Some((_, password)) => password.to_owned(),
            None => return false,
        }
    } else {
        return false;
    };

    hash_token(&supplied) == *expected
}

async fn admin_auth(
    State(state): State<AdminState>,
    request: Request<Body>,
    next: axum::middleware::Next,
) -> Response<Body> {
    let allowed = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| admin_credentials_ok(value, &state.token_hash));

    if allowed {
        return next.run(request).await;
    }

    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            "www-authenticate",
            "Basic realm=\"SENTINEL-API admin\", charset=\"UTF-8\"",
        )
        .header("cache-control", "no-store")
        .body(Body::from("Unauthorized"))
        .expect("static response is valid")
}

fn asset(content_type: &'static str, body: &'static str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", content_type)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header(
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        .body(Body::from(body))
        .expect("static response is valid")
}

async fn admin_index() -> Response<Body> {
    asset("text/html; charset=utf-8", include_str!("admin/index.html"))
}

async fn admin_js() -> Response<Body> {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("admin/app.js"),
    )
}

async fn admin_css() -> Response<Body> {
    asset("text/css; charset=utf-8", include_str!("admin/style.css"))
}

async fn admin_summary(State(state): State<AdminState>) -> axum::Json<serde_json::Value> {
    let (totals, by_client, recent) = {
        let stats = stats().lock().unwrap_or_else(|error| error.into_inner());
        (
            stats.totals.clone(),
            stats.by_client.clone(),
            stats
                .recent
                .iter()
                .rev()
                .take(100)
                .cloned()
                .collect::<Vec<_>>(),
        )
    };

    let live = current(&state.live);

    let clients: Vec<_> = live
        .policy
        .clients
        .iter()
        .map(|client| {
            let count = |event: &str| {
                by_client
                    .get(&client.name)
                    .and_then(|events| events.get(event))
                    .copied()
                    .unwrap_or(0)
            };
            serde_json::json!({
                "name": client.name,
                "limit_per_minute": client.rate_limit_per_minute.unwrap_or(state.rate_limit_per_minute),
                "allow": count("allow"),
                "deny": count("deny"),
                "rate_limited": count("rate_limited"),
                "bad_path": count("bad_path"),
            })
        })
        .collect();

    let permissions: Vec<_> = live
        .policy
        .permissions
        .iter()
        .map(|permission| {
            serde_json::json!({
                "client": permission.client,
                "method": permission.method,
                "path": permission.path,
            })
        })
        .collect();

    axum::Json(serde_json::json!({
        "uptime_secs": state.started.elapsed().as_secs(),
        "upstream": state.upstream,
        "rate_limit_per_minute": state.rate_limit_per_minute,
        "totals": totals,
        "clients": clients,
        "permissions": permissions,
        "recent": recent,
    }))
}

fn prom_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Prometheus text format. Served on the dashboard listener behind the same login,
/// so a scraper uses `Authorization: Bearer <SENTINEL_ADMIN_TOKEN>`.
async fn admin_metrics(State(state): State<AdminState>) -> Response<Body> {
    let (totals, by_client) = {
        let stats = stats().lock().unwrap_or_else(|error| error.into_inner());
        (stats.totals.clone(), stats.by_client.clone())
    };
    let live = current(&state.live);

    let mut out = String::new();
    out.push_str("# HELP sentinel_events_total Gateway events by type since start.\n");
    out.push_str("# TYPE sentinel_events_total counter\n");
    let mut events: Vec<_> = totals.iter().collect();
    events.sort();
    for (event, count) in events {
        out.push_str(&format!(
            "sentinel_events_total{{event=\"{}\"}} {count}\n",
            prom_label(event)
        ));
    }

    out.push_str(
        "# HELP sentinel_client_events_total Gateway events by client and type since start.\n",
    );
    out.push_str("# TYPE sentinel_client_events_total counter\n");
    let mut clients: Vec<_> = by_client.iter().collect();
    clients.sort_by(|a, b| a.0.cmp(b.0));
    for (client, events) in clients {
        let mut events: Vec<_> = events.iter().collect();
        events.sort();
        for (event, count) in events {
            out.push_str(&format!(
                "sentinel_client_events_total{{client=\"{}\",event=\"{}\"}} {count}\n",
                prom_label(client),
                prom_label(event)
            ));
        }
    }

    out.push_str("# HELP sentinel_uptime_seconds Seconds since the gateway started.\n");
    out.push_str("# TYPE sentinel_uptime_seconds gauge\n");
    out.push_str(&format!(
        "sentinel_uptime_seconds {}\n",
        state.started.elapsed().as_secs()
    ));
    out.push_str(
        "# HELP sentinel_clients Clients in the active policy.\n# TYPE sentinel_clients gauge\n",
    );
    out.push_str(&format!("sentinel_clients {}\n", live.policy.clients.len()));
    out.push_str("# HELP sentinel_permissions Permissions in the active policy.\n# TYPE sentinel_permissions gauge\n");
    out.push_str(&format!(
        "sentinel_permissions {}\n",
        live.policy.permissions.len()
    ));

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Body::from(out))
        .expect("metrics response is valid")
}

fn admin_router(state: AdminState) -> Router {
    Router::new()
        .route("/metrics", get(admin_metrics))
        .route("/", get(admin_index))
        .route("/app.js", get(admin_js))
        .route("/style.css", get(admin_css))
        .route("/api/summary", get(admin_summary))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin_auth,
        ))
        .with_state(state)
}

/// Validates the dashboard settings. Returns the address and the hashed admin token.
fn load_admin(
    addr: &str,
    allow_non_loopback: bool,
    clients_by_token: &HashMap<TokenHash, String>,
) -> Result<(SocketAddr, TokenHash), String> {
    let address: SocketAddr = addr
        .parse()
        .map_err(|error| format!("invalid admin_listen_addr: {error}"))?;
    if !address.ip().is_loopback() && !allow_non_loopback {
        return Err(
            "admin_listen_addr must be a loopback address unless admin_allow_non_loopback = true"
                .to_owned(),
        );
    }

    let token = env::var("SENTINEL_ADMIN_TOKEN")
        .map_err(|_| "the dashboard needs SENTINEL_ADMIN_TOKEN to be set".to_owned())?;
    if token.len() < MIN_TOKEN_LENGTH || !token.is_ascii() || token.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "SENTINEL_ADMIN_TOKEN must be at least {MIN_TOKEN_LENGTH} ASCII characters without whitespace"
        ));
    }
    let hash = hash_token(&token);
    if clients_by_token.contains_key(&hash) {
        return Err("SENTINEL_ADMIN_TOKEN must differ from every client token".to_owned());
    }

    Ok((address, hash))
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
    // Optional read only dashboard. Off unless an address is set. Needs SENTINEL_ADMIN_TOKEN.
    #[serde(default)]
    admin_listen_addr: Option<String>,
    // The dashboard refuses non loopback addresses unless this is true (for example inside Docker).
    #[serde(default)]
    admin_allow_non_loopback: bool,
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
    fn allow(&self, client: &str, limit_override: Option<u32>) -> bool {
        let limit = limit_override.unwrap_or(self.limit);
        let mut clients = self
            .clients
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        let entry = clients.entry(client.to_owned()).or_insert((now, 0));

        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= limit {
            return false;
        }

        entry.1 += 1;
        true
    }
}

#[derive(Clone)]
struct AppState {
    // Policy and token table, swapped atomically when policy.toml is reloaded.
    // Tokens are loaded from server environment variables and never logged.
    live: SharedLive,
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
        if client.rate_limit_per_minute == Some(0) {
            return Err(format!(
                "client {:?} has rate_limit_per_minute = 0",
                client.name
            ));
        }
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

fn config_path() -> String {
    // SENTINEL_CONFIG lets containers and services point at their own config file.
    env::var("SENTINEL_CONFIG").unwrap_or_else(|_| "gateway.toml".to_owned())
}

fn load_config() -> Result<(GatewayConfig, reqwest::Url), String> {
    let path = config_path();
    let text = fs::read_to_string(&path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let config: GatewayConfig =
        toml::from_str(&text).map_err(|error| format!("invalid {path}: {error}"))?;

    let upstream = parse_upstream_base_url(&config.upstream_base_url)
        .map_err(|error| format!("invalid upstream configuration: {error}"))?;
    if config.rate_limit_per_minute == 0 {
        return Err("rate_limit_per_minute must be at least 1".to_owned());
    }
    config
        .listen_addr
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid listen_addr: {error}"))?;

    Ok((config, upstream))
}

/// Reads, validates and loads the tokens for a policy file. Never partially applies.
fn build_live(policy_file: &str) -> Result<Live, String> {
    let text = fs::read_to_string(policy_file)
        .map_err(|error| format!("cannot read {policy_file}: {error}"))?;
    let policy: Policy =
        toml::from_str(&text).map_err(|error| format!("invalid {policy_file}: {error}"))?;
    validate_policy(&policy).map_err(|error| format!("invalid policy: {error}"))?;

    let mut clients_by_token = HashMap::new();
    for client in &policy.clients {
        load_token(&client.token_env, &client.name, &mut clients_by_token)
            .map_err(|error| format!("token for client {}: {error}", client.name))?;
    }

    Ok(Live {
        policy,
        clients_by_token,
    })
}

/// Loads the policy again and swaps it in. On any error the old policy stays active.
fn try_reload(
    policy_file: &str,
    live: &SharedLive,
    reserved: Option<TokenHash>,
) -> Result<(), String> {
    let new_live = build_live(policy_file)?;
    if reserved.is_some_and(|hash| new_live.clients_by_token.contains_key(&hash)) {
        return Err("a client token matches SENTINEL_ADMIN_TOKEN".to_owned());
    }
    *live.write().unwrap_or_else(|error| error.into_inner()) = Arc::new(new_live);
    Ok(())
}

fn file_stamp(path: &str) -> Option<(Option<SystemTime>, u64)> {
    fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.modified().ok(), metadata.len()))
}

/// Polls the policy file and reloads it when it changes. Polling works the same on
/// Linux, macOS and Windows. A bad edit is logged and ignored.
async fn watch_policy(policy_file: String, live: SharedLive, reserved: Option<TokenHash>) {
    let mut last = file_stamp(&policy_file);
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.tick().await;

    loop {
        ticker.tick().await;
        let stamp = file_stamp(&policy_file);
        if stamp == last {
            continue;
        }
        last = stamp;

        match try_reload(&policy_file, &live, reserved) {
            Ok(()) => audit("policy_reloaded", None, "-", &policy_file),
            Err(error) => {
                eprintln!("[RELOAD FAILED] {error}");
                audit("reload_failed", None, "-", &error);
            }
        }
    }
}

/// Validates everything the gateway needs to start, without starting it.
fn check_config() -> Result<Vec<String>, String> {
    let (config, upstream) = load_config()?;
    let live = build_live(&config.policy_file)?;

    let mut lines = vec![
        format!("upstream: {upstream}"),
        format!("listen: {}", config.listen_addr),
        format!(
            "clients: {}, permissions: {}",
            live.policy.clients.len(),
            live.policy.permissions.len()
        ),
        format!(
            "default rate limit: {} per minute",
            config.rate_limit_per_minute
        ),
    ];
    match &config.admin_listen_addr {
        Some(addr) => {
            load_admin(
                addr,
                config.admin_allow_non_loopback,
                &live.clients_by_token,
            )?;
            lines.push(format!("dashboard: http://{addr}"));
        }
        None => lines.push("dashboard: off".to_owned()),
    }
    Ok(lines)
}

fn fail(message: &str) -> ! {
    eprintln!("sentinel-api: {message}");
    std::process::exit(1);
}

const USAGE: &str = "SENTINEL-API: a small policy gateway for API access\n\n\
USAGE:\n    sentinel-api              start the gateway\n    sentinel-api check-config validate the configuration and exit\n    sentinel-api --version    print the version\n\n\
Configuration is read from gateway.toml, or the file named by SENTINEL_CONFIG.";

async fn proxy_handler(State(state): State<AppState>, request: Request<Body>) -> Response<Body> {
    let (parts, body) = request.into_parts();
    // One consistent snapshot of policy and tokens for the whole request.
    let live = current(&state.live);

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
    // Log paths the same way for every event: without the gateway's own /proxy prefix.
    let logged_path = parts
        .uri
        .path()
        .strip_prefix("/proxy")
        .unwrap_or_else(|| parts.uri.path());

    let client_name =
        match supplied_token.and_then(|token| live.clients_by_token.get(&hash_token(token))) {
            Some(client) => client,
            None => {
                audit("unauthorized", None, method, logged_path);
                return response(StatusCode::UNAUTHORIZED, "Unauthorized");
            }
        };

    // Rate limit per authenticated client, before any other work is done.
    let client_limit = live
        .policy
        .clients
        .iter()
        .find(|client| client.name == *client_name)
        .and_then(|client| client.rate_limit_per_minute);
    if !state.rate_limiter.allow(client_name, client_limit) {
        audit("rate_limited", Some(client_name), method, logged_path);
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
    let permitted = live.policy.permissions.iter().any(|permission| {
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
            audit("body_too_large", Some(client_name), method, api_path);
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
    match env::args().nth(1).as_deref() {
        Some("check-config") => match check_config() {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
                println!("Config OK");
                return Ok(());
            }
            Err(error) => fail(&error),
        },
        Some("--version" | "-V") => {
            println!("sentinel-api {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return Ok(());
        }
        Some(other) => fail(&format!("unknown argument {other:?}. Try --help")),
        None => {}
    }

    let (config, upstream_base_url) = load_config().unwrap_or_else(|error| fail(&error));
    let live = build_live(&config.policy_file).unwrap_or_else(|error| fail(&error));

    let admin = config.admin_listen_addr.as_ref().map(|addr| {
        load_admin(
            addr,
            config.admin_allow_non_loopback,
            &live.clients_by_token,
        )
        .unwrap_or_else(|error| fail(&format!("invalid dashboard configuration: {error}")))
    });
    let reserved_hash = admin.as_ref().map(|(_, hash)| *hash);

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

    let upstream_display = upstream_base_url.to_string();
    let shared: SharedLive = Arc::new(RwLock::new(Arc::new(live)));
    tokio::spawn(watch_policy(
        config.policy_file.clone(),
        shared.clone(),
        reserved_hash,
    ));

    let state = AppState {
        live: shared.clone(),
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

    if let Some((admin_address, token_hash)) = admin {
        let admin_listener = tokio::net::TcpListener::bind(admin_address).await?;
        let admin_app = admin_router(AdminState {
            live: shared,
            token_hash,
            upstream: upstream_display,
            rate_limit_per_minute: config.rate_limit_per_minute,
            started: Instant::now(),
        });
        println!(
            "{}",
            serde_json::json!({"ts": now_secs(), "event": "admin_listening", "addr": admin_address.to_string()})
        );
        tokio::spawn(async move {
            if let Err(error) = axum::serve(admin_listener, admin_app)
                .with_graceful_shutdown(shutdown_signal())
                .await
            {
                eprintln!("[ADMIN SERVER ERROR] {error}");
            }
        });
    }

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
            live: shared_live(policy, clients_by_token),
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

        assert!(limiter.allow("demo-app", None));
        assert!(limiter.allow("demo-app", None));
        assert!(!limiter.allow("demo-app", None));

        // Another client has its own budget.
        assert!(limiter.allow("billing-app", None));
    }

    #[test]
    fn rate_limiter_resets_after_window() {
        let limiter = RateLimiter::new(1, Duration::from_millis(50));

        assert!(limiter.allow("demo-app", None));
        assert!(!limiter.allow("demo-app", None));
        std::thread::sleep(Duration::from_millis(80));
        assert!(limiter.allow("demo-app", None));
    }

    fn shared_live(policy: Policy, clients_by_token: HashMap<TokenHash, String>) -> SharedLive {
        Arc::new(RwLock::new(Arc::new(Live {
            policy,
            clients_by_token,
        })))
    }

    fn client(name: &str, token_env: &str) -> ClientConfig {
        ClientConfig {
            name: name.to_owned(),
            token_env: token_env.to_owned(),
            rate_limit_per_minute: None,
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
    fn admin_credentials_accept_basic_and_bearer_only_when_correct() {
        let token = "admin-token-for-unit-tests-0123456789";
        let expected = hash_token(token);

        let basic = format!("Basic {}", BASE64.encode(format!("anyone:{token}")));
        assert!(admin_credentials_ok(&basic, &expected));
        assert!(admin_credentials_ok(&format!("Bearer {token}"), &expected));

        let wrong = format!("Basic {}", BASE64.encode("anyone:wrong-password"));
        assert!(!admin_credentials_ok(&wrong, &expected));
        assert!(!admin_credentials_ok("Bearer nope", &expected));
        assert!(!admin_credentials_ok("Basic not-base64!!", &expected));
        assert!(!admin_credentials_ok(
            &format!("Basic {}", BASE64.encode(token)),
            &expected
        ));
        assert!(!admin_credentials_ok("", &expected));
    }

    #[tokio::test]
    async fn dashboard_requires_login_and_serves_safe_assets() {
        let token = "admin-token-for-dashboard-tests-0123456789";
        let state = AdminState {
            live: shared_live(
                Policy {
                    clients: vec![client("demo-app", "DEMO_TOKEN")],
                    permissions: vec![permission("demo-app")],
                },
                HashMap::new(),
            ),
            token_hash: hash_token(token),
            upstream: "http://127.0.0.1:9001/".to_owned(),
            rate_limit_per_minute: 60,
            started: Instant::now(),
        };

        // An attacker controlled path must come back as plain JSON text, never as markup.
        record(&audit_entry(
            "deny",
            Some("demo-app"),
            "GET",
            "/<script>alert(1)</script>",
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, admin_router(state)).await.unwrap();
        });

        let http = reqwest::Client::new();
        let base = format!("http://{address}");

        let denied = http
            .get(format!("{base}/api/summary"))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert!(denied.headers().contains_key("www-authenticate"));
        let denied_page = http.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(denied_page.status(), StatusCode::UNAUTHORIZED);

        let summary = http
            .get(format!("{base}/api/summary"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(summary.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&summary.text().await.unwrap()).unwrap();
        assert_eq!(body["clients"][0]["name"], "demo-app");
        assert_eq!(body["permissions"][0]["path"], "/v1/status");
        assert!(body.to_string().contains("alert(1)"));
        assert!(!body.to_string().contains("DEMO_TOKEN"));

        let page = http
            .get(format!("{base}/"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let csp = page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(csp.contains("default-src 'none'") && csp.contains("script-src 'self'"));
        assert!(page.text().await.unwrap().contains("SENTINEL API"));
    }

    #[test]
    fn dashboard_config_is_validated() {
        let none = HashMap::new();
        // SAFETY: tests in this module that touch this variable run in this one test only.
        unsafe {
            env::set_var(
                "SENTINEL_ADMIN_TOKEN",
                "admin-token-for-config-tests-0123456789",
            )
        };

        assert!(load_admin("127.0.0.1:8081", false, &none).is_ok());
        assert!(load_admin("0.0.0.0:8081", false, &none).is_err());
        assert!(load_admin("0.0.0.0:8081", true, &none).is_ok());
        assert!(load_admin("not-an-address", false, &none).is_err());

        let clash = HashMap::from([(
            hash_token("admin-token-for-config-tests-0123456789"),
            "demo-app".to_owned(),
        )]);
        assert!(load_admin("127.0.0.1:8081", false, &clash).is_err());

        unsafe { env::set_var("SENTINEL_ADMIN_TOKEN", "short") };
        assert!(load_admin("127.0.0.1:8081", false, &none).is_err());
        unsafe { env::remove_var("SENTINEL_ADMIN_TOKEN") };
        assert!(load_admin("127.0.0.1:8081", false, &none).is_err());
    }

    #[test]
    fn per_client_rate_limit_overrides_default() {
        let limiter = RateLimiter::new(100, Duration::from_secs(60));

        assert!(limiter.allow("slow-app", Some(1)));
        assert!(!limiter.allow("slow-app", Some(1)));
        assert!(limiter.allow("fast-app", None));
        assert!(limiter.allow("fast-app", None));
    }

    #[test]
    fn policy_validation_rejects_zero_client_limit() {
        let mut limited = client("demo-app", "DEMO_TOKEN");
        limited.rate_limit_per_minute = Some(0);
        let policy = Policy {
            clients: vec![limited],
            permissions: vec![permission("demo-app")],
        };
        assert!(validate_policy(&policy).is_err());
    }

    #[test]
    fn reload_swaps_good_policy_and_keeps_old_one_on_bad_edits() {
        const TOKEN_A: &str = "reload-test-token-a-0123456789abcdefghij";
        const TOKEN_B: &str = "reload-test-token-b-0123456789abcdefghij";
        // SAFETY: these variable names are used by this test only.
        unsafe {
            env::set_var("SENTINEL_RELOAD_TEST_TOKEN_A", TOKEN_A);
            env::set_var("SENTINEL_RELOAD_TEST_TOKEN_B", TOKEN_B);
        }

        let dir = env::temp_dir().join(format!("sentinel-reload-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("policy.toml");
        let path = file.to_str().unwrap().to_owned();

        let one = "[[clients]]\nname = \"one\"\ntoken_env = \"SENTINEL_RELOAD_TEST_TOKEN_A\"\n\n\
                   [[permissions]]\nclient = \"one\"\npath = \"/v1/status\"\nmethod = \"GET\"\n";
        let two = format!(
            "{one}\n[[clients]]\nname = \"two\"\ntoken_env = \"SENTINEL_RELOAD_TEST_TOKEN_B\"\n\n\
             [[permissions]]\nclient = \"two\"\npath = \"/v1/users\"\nmethod = \"GET\"\n"
        );

        fs::write(&file, one).unwrap();
        let live: SharedLive = Arc::new(RwLock::new(Arc::new(build_live(&path).unwrap())));
        assert_eq!(current(&live).policy.permissions.len(), 1);
        assert!(
            !current(&live)
                .clients_by_token
                .contains_key(&hash_token(TOKEN_B))
        );

        // A good edit takes effect, including the new client's token.
        fs::write(&file, &two).unwrap();
        assert!(try_reload(&path, &live, None).is_ok());
        assert_eq!(current(&live).policy.permissions.len(), 2);
        assert!(
            current(&live)
                .clients_by_token
                .contains_key(&hash_token(TOKEN_B))
        );

        // A permission for an unknown client is rejected and the old policy stays.
        fs::write(
            &file,
            "[[clients]]\nname = \"one\"\ntoken_env = \"SENTINEL_RELOAD_TEST_TOKEN_A\"\n\n\
             [[permissions]]\nclient = \"ghost\"\npath = \"/v1/status\"\nmethod = \"GET\"\n",
        )
        .unwrap();
        assert!(try_reload(&path, &live, None).is_err());
        assert_eq!(current(&live).policy.permissions.len(), 2);

        // Broken TOML and a missing file are rejected too.
        fs::write(&file, "this is [[[ not toml").unwrap();
        assert!(try_reload(&path, &live, None).is_err());
        assert_eq!(current(&live).policy.permissions.len(), 2);
        fs::remove_file(&file).unwrap();
        assert!(try_reload(&path, &live, None).is_err());
        assert_eq!(current(&live).policy.permissions.len(), 2);

        // A client token that equals the admin token is refused.
        fs::write(&file, &two).unwrap();
        assert!(try_reload(&path, &live, Some(hash_token(TOKEN_A))).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn metric_labels_are_escaped() {
        assert_eq!(prom_label(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(prom_label("line\nbreak"), "line\\nbreak");
    }

    #[tokio::test]
    async fn metrics_endpoint_needs_login_and_reports_counts() {
        let token = "admin-token-for-metrics-tests-0123456789";
        let state = AdminState {
            live: shared_live(
                Policy {
                    clients: vec![client("metrics-test-client", "X")],
                    permissions: vec![permission("metrics-test-client")],
                },
                HashMap::new(),
            ),
            token_hash: hash_token(token),
            upstream: "http://127.0.0.1:9001/".to_owned(),
            rate_limit_per_minute: 60,
            started: Instant::now(),
        };
        record(&audit_entry(
            "deny",
            Some("metrics-test-client"),
            "GET",
            "/v1/users",
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, admin_router(state)).await.unwrap();
        });

        let http = reqwest::Client::new();
        let url = format!("http://{address}/metrics");
        assert_eq!(
            http.get(&url).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let response = http.get(&url).bearer_auth(token).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        let body = response.text().await.unwrap();
        assert!(body.contains(
            "sentinel_client_events_total{client=\"metrics-test-client\",event=\"deny\"} 1"
        ));
        assert!(body.contains("sentinel_clients 1"));
        assert!(body.contains("# TYPE sentinel_uptime_seconds gauge"));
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
