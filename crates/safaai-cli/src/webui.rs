//! `safaai ui`: a local web dashboard served by the Safaai binary itself.
//!
//! Security model (the page can move and restore files, so it is treated like a privileged API):
//! - Binds to `127.0.0.1` only, on a random port by default.
//! - Every `/api/*` call must be a `POST` carrying a per-launch random token in the `X-Safaai-Token`
//!   header. Browsers cannot attach custom headers cross-origin without a CORS preflight, which this
//!   server never approves, so other websites cannot drive it (CSRF).
//! - The `Host` header must name this server (defeats DNS-rebinding), and any `Origin` must be ours.
//! - Static assets are served with a strict Content-Security-Policy (no inline script, no remote
//!   resources), and the front-end renders every file name with `textContent` only (no HTML injection).
//! - Nothing is ever fetched from or sent to the network.

use std::io::Read;
use std::path::{Path, PathBuf};

use safaai_core::{
    build_cleanup_plan, execute_plan, find_spacious_secondary_drive, load_last_root_hint, undo_run,
    CleanupPlan, ExecutionOptions, Journal, QuarantineStrategy, SafaaiError, ScanConfig,
};
use serde::Deserialize;
use serde_json::{json, Value};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_CSS: &str = include_str!("../assets/app.css");
const APP_JS: &str = include_str!("../assets/app.js");
const FAVICON_SVG: &str = include_str!("../assets/favicon.svg");

const MAX_BODY_BYTES: u64 = 1024 * 1024;
const TOKEN_HEADER: &str = "x-safaai-token";

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub struct UiOptions {
    pub port: u16,
    pub open_browser: bool,
    pub stale_days: u64,
    pub retention_days: u64,
    pub allow_elevated: bool,
}

/// Transport-independent request, so the security checks and handlers are unit-testable.
#[derive(Debug, Default)]
pub struct ApiRequest {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub token: Option<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct ApiResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub shutdown: bool,
}

impl ApiResponse {
    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_vec(value).unwrap_or_default(),
            shutdown: false,
        }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, &json!({ "error": message.into() }))
    }

    fn asset(content_type: &'static str, body: &str) -> Self {
        Self {
            status: 200,
            content_type,
            body: body.as_bytes().to_vec(),
            shutdown: false,
        }
    }
}

pub struct UiState {
    token: String,
    port: u16,
    stale_days: u64,
    retention_days: u64,
    allow_elevated: bool,
    last_plan: Option<CleanupPlan>,
}

impl UiState {
    pub fn new(token: String, port: u16, opts: &UiOptions) -> Self {
        Self {
            token,
            port,
            stale_days: opts.stale_days,
            retention_days: opts.retention_days,
            allow_elevated: opts.allow_elevated,
            last_plan: None,
        }
    }

    fn host_is_ours(&self, host: Option<&str>) -> bool {
        let Some(host) = host else {
            return false;
        };
        let host = host.trim().to_ascii_lowercase();
        host == format!("127.0.0.1:{}", self.port) || host == format!("localhost:{}", self.port)
    }

    fn origin_is_ours(&self, origin: Option<&str>) -> bool {
        match origin {
            None => true, // same-origin GET navigations and some fetches omit Origin
            Some(o) => {
                let o = o.trim().to_ascii_lowercase();
                o == format!("http://127.0.0.1:{}", self.port)
                    || o == format!("http://localhost:{}", self.port)
            }
        }
    }

    fn token_matches(&self, presented: Option<&str>) -> bool {
        presented.is_some_and(|p| constant_time_eq(p.as_bytes(), self.token.as_bytes()))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn new_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Starts the dashboard and blocks until the user quits from the page or presses Ctrl+C.
pub fn run(opts: UiOptions) -> Result<(), Box<dyn std::error::Error>> {
    let server = tiny_http::Server::http(("127.0.0.1", opts.port))
        .map_err(|e| format!("could not start the local dashboard: {e}"))?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|a| a.port())
        .ok_or("could not determine the dashboard port")?;

    let token = new_token();
    let url = format!("http://127.0.0.1:{port}/#token={token}");
    let mut state = UiState::new(token, port, &opts);

    println!();
    println!("  ◆ Safaai dashboard is running locally (nothing leaves this computer).");
    println!("    Open: {url}");
    println!("    Press Ctrl+C here, or click Quit in the page, to stop.");
    println!();
    if opts.open_browser {
        open_in_browser(&url);
    }

    for mut request in server.incoming_requests() {
        let api_req = to_api_request(&mut request);
        let resp = handle(&mut state, &api_req);
        let shutdown = resp.shutdown;
        let _ = request.respond(to_tiny_response(resp));
        if shutdown {
            println!("  Dashboard stopped.");
            break;
        }
    }
    Ok(())
}

fn to_api_request(request: &mut tiny_http::Request) -> ApiRequest {
    let header = |name: &str| {
        request
            .headers()
            .iter()
            .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str().to_string())
    };
    let host = header("host");
    let origin = header("origin");
    let token = header(TOKEN_HEADER);
    let content_type = header("content-type");
    let method = request.method().as_str().to_ascii_uppercase();
    let path = request.url().split('?').next().unwrap_or("/").to_string();

    let mut body = Vec::new();
    let _ = request
        .as_reader()
        .take(MAX_BODY_BYTES + 1)
        .read_to_end(&mut body);

    ApiRequest {
        method,
        path,
        host,
        origin,
        token,
        content_type,
        body,
    }
}

fn to_tiny_response(resp: ApiResponse) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let header = |k: &str, v: &str| tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).ok();
    let mut out = tiny_http::Response::from_data(resp.body).with_status_code(resp.status);
    for h in [
        header("Content-Type", resp.content_type),
        header("Content-Security-Policy", CSP),
        header("X-Content-Type-Options", "nosniff"),
        header("Referrer-Policy", "no-referrer"),
        header("X-Frame-Options", "DENY"),
        header("Cross-Origin-Opener-Policy", "same-origin"),
        header("Cross-Origin-Resource-Policy", "same-origin"),
        header("Cache-Control", "no-store"),
    ]
    .into_iter()
    .flatten()
    {
        out.add_header(h);
    }
    out
}

/// Routes one request after enforcing host / origin / token / method checks.
pub fn handle(state: &mut UiState, req: &ApiRequest) -> ApiResponse {
    if !state.host_is_ours(req.host.as_deref()) {
        return ApiResponse::error(403, "Unexpected Host header");
    }
    if !state.origin_is_ours(req.origin.as_deref()) {
        return ApiResponse::error(403, "Cross-origin requests are not allowed");
    }

    if !req.path.starts_with("/api/") {
        if req.method != "GET" && req.method != "HEAD" {
            return ApiResponse::error(405, "Method not allowed");
        }
        return match req.path.as_str() {
            "/" | "/index.html" => ApiResponse::asset("text/html; charset=utf-8", INDEX_HTML),
            "/app.css" => ApiResponse::asset("text/css; charset=utf-8", APP_CSS),
            "/app.js" => ApiResponse::asset("text/javascript; charset=utf-8", APP_JS),
            "/favicon.svg" => ApiResponse::asset("image/svg+xml", FAVICON_SVG),
            _ => ApiResponse::error(404, "Not found"),
        };
    }

    if req.method != "POST" {
        return ApiResponse::error(405, "API calls must use POST");
    }
    if !state.token_matches(req.token.as_deref()) {
        return ApiResponse::error(
            401,
            "Missing or invalid session token — reopen the link printed in the terminal",
        );
    }
    if !req
        .content_type
        .as_deref()
        .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json"))
    {
        return ApiResponse::error(415, "Expected application/json");
    }
    if req.body.len() as u64 > MAX_BODY_BYTES {
        return ApiResponse::error(413, "Request too large");
    }

    let result = match req.path.as_str() {
        "/api/info" => Ok(api_info()),
        "/api/scan" => parse(&req.body).and_then(|b| api_scan(state, b)),
        "/api/apply" => parse(&req.body).and_then(|b| api_apply(state, b)),
        "/api/undo" => parse(&req.body).and_then(|b| api_undo(state, b)),
        "/api/history" => parse(&req.body).and_then(api_history),
        "/api/browse" => parse(&req.body).and_then(api_browse),
        "/api/receipt" => parse(&req.body).and_then(api_receipt),
        "/api/shutdown" => {
            let mut r = ApiResponse::json(200, &json!({ "ok": true }));
            r.shutdown = true;
            return r;
        }
        _ => return ApiResponse::error(404, "Unknown API endpoint"),
    };

    match result {
        Ok(value) => ApiResponse::json(200, &value),
        Err(msg) => ApiResponse::error(400, msg),
    }
}

fn parse<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, String> {
    let body = if body.is_empty() {
        b"{}" as &[u8]
    } else {
        body
    };
    serde_json::from_slice(body).map_err(|e| format!("Invalid request: {e}"))
}

fn friendly(err: SafaaiError) -> String {
    err.to_string()
}

fn refuse_if_elevated(state: &UiState) -> Result<(), String> {
    if safaai_core::safety::is_elevated() && !state.allow_elevated {
        return Err(
            "Refusing to change files while running as Administrator / root. \
                    Restart `safaai ui` from a normal terminal."
                .into(),
        );
    }
    Ok(())
}

fn policy_summary() -> Value {
    match safaai_core::EffectivePolicy::system() {
        Ok(p) => json!({
            "managed": p.is_managed(),
            "rules": p.describe(),
            "allow_free_space": p.allows_free_space(),
        }),
        Err(e) => json!({ "managed": true, "rules": [e.to_string()], "allow_free_space": false }),
    }
}

#[derive(Deserialize)]
struct BrowseBody {
    #[serde(default)]
    path: Option<PathBuf>,
}

/// Lists sub-folders so users can pick a folder instead of typing a path. Read-only: names only.
fn api_browse(body: BrowseBody) -> Result<Value, String> {
    let Some(path) = body.path.filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(json!({ "path": null, "parent": null, "entries": browse_roots() }));
    };
    let abs = std::path::absolute(&path).map_err(|e| e.to_string())?;
    let read =
        std::fs::read_dir(&abs).map_err(|e| format!("Cannot open '{}': {e}", abs.display()))?;
    let mut entries: Vec<(String, PathBuf)> = read
        .flatten()
        .filter(|e| {
            std::fs::symlink_metadata(e.path())
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
        })
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .filter(|(name, _)| {
            !name.starts_with('.')
                && !name.starts_with('$')
                && !name.eq_ignore_ascii_case("System Volume Information")
        })
        .collect();
    entries.sort_by_key(|(name, _)| name.to_lowercase());
    entries.truncate(1000);
    Ok(json!({
        "path": abs,
        "parent": abs.parent(),
        "protected": safaai_core::safety::is_protected_system_root(&abs),
        "entries": entries
            .into_iter()
            .map(|(name, path)| json!({ "name": name, "path": path }))
            .collect::<Vec<_>>(),
    }))
}

fn browse_roots() -> Vec<Value> {
    let mut roots = Vec::new();
    for key in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(key) {
            let p = PathBuf::from(&home);
            if p.is_dir() && !roots.iter().any(|r: &Value| r["path"] == json!(p)) {
                roots.push(json!({ "name": "Home", "path": p }));
            }
        }
    }
    #[cfg(windows)]
    for letter in b'A'..=b'Z' {
        let drive = PathBuf::from(format!("{}:\\", letter as char));
        if drive.is_dir() {
            roots.push(json!({ "name": format!("Drive {}:", letter as char), "path": drive }));
        }
    }
    #[cfg(not(windows))]
    roots.push(json!({ "name": "Computer (/)", "path": "/" }));
    roots
}

#[derive(Deserialize)]
struct ReceiptBody {
    folder: PathBuf,
    #[serde(default)]
    run_id: Option<String>,
}

fn api_receipt(body: ReceiptBody) -> Result<Value, String> {
    let receipt =
        safaai_core::build_receipt(&body.folder, body.run_id.as_deref()).map_err(friendly)?;
    let markdown = safaai_core::render_markdown(&receipt);
    Ok(json!({ "receipt": receipt, "markdown": markdown }))
}

fn api_info() -> Value {
    let mut suggestions: Vec<PathBuf> = Vec::new();
    for key in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(key) {
            for sub in ["Downloads", "Desktop", "Documents"] {
                let p = Path::new(&home).join(sub);
                if p.is_dir() && !suggestions.contains(&p) {
                    suggestions.push(p);
                }
            }
        }
    }
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "elevated": safaai_core::safety::is_elevated(),
        "suggested_folders": suggestions,
        "last_folder": load_last_root_hint(),
        "platform": std::env::consts::OS,
        "policy": policy_summary(),
    })
}

#[derive(Deserialize)]
struct ScanBody {
    folder: PathBuf,
    #[serde(default)]
    stale_days: Option<u64>,
    #[serde(default = "default_true")]
    group: bool,
}

fn default_true() -> bool {
    true
}

fn api_scan(state: &mut UiState, body: ScanBody) -> Result<Value, String> {
    let mut cfg = ScanConfig::new(&body.folder);
    cfg.stale_installer_days = body.stale_days.unwrap_or(state.stale_days);
    cfg.quarantine_retention_days = state.retention_days;
    cfg.include_grouping = body.group;

    let plan = build_cleanup_plan(&cfg).map_err(friendly)?;
    let evac_available = find_spacious_secondary_drive(&plan.target_root).is_some();
    let preview = execute_plan(
        &plan,
        &ExecutionOptions {
            dry_run: true,
            retention_days: state.retention_days,
            ..Default::default()
        },
    )
    .map_err(friendly)?;

    let out = json!({
        "plan": &plan,
        "preview": preview,
        "evac_available": evac_available,
    });
    state.last_plan = Some(plan);
    Ok(out)
}

#[derive(Deserialize)]
struct ApplyBody {
    /// Must match the folder of the last scan, so a stale page cannot apply a different plan.
    folder: PathBuf,
    #[serde(default)]
    disabled_seqs: Vec<usize>,
    #[serde(default)]
    free_space: bool,
}

fn api_apply(state: &mut UiState, body: ApplyBody) -> Result<Value, String> {
    // "Nothing to apply" is reported before the elevation check so the message is accurate even on
    // elevated machines (e.g. CI runners, which run as Administrator). Nothing is ever applied
    // while elevated: the guard below still runs before any file is touched.
    let Some(plan) = state.last_plan.as_ref() else {
        return Err("Scan a folder first.".into());
    };
    refuse_if_elevated(state)?;
    let requested = std::path::absolute(&body.folder).unwrap_or_else(|_| body.folder.clone());
    if safaai_core::safety::path_key(&requested) != safaai_core::safety::path_key(&plan.target_root)
    {
        return Err("The folder changed since the last scan — please scan again.".into());
    }

    let mut filtered = plan.clone();
    filtered
        .actions
        .retain(|a| !body.disabled_seqs.contains(&a.seq));
    if filtered.actions.is_empty() {
        return Err("Nothing selected to apply.".into());
    }

    let strategy = if body.free_space {
        if find_spacious_secondary_drive(&filtered.target_root).is_some() {
            QuarantineStrategy::SmartAuto
        } else {
            QuarantineStrategy::OsRecycleBin
        }
    } else {
        QuarantineStrategy::SmartAuto
    };

    let report = execute_plan(
        &filtered,
        &ExecutionOptions {
            dry_run: false,
            retention_days: state.retention_days,
            verify_hashes_before_move: false,
            quarantine_strategy: strategy,
        },
    )
    .map_err(friendly)?;
    // A plan is single-use: files on disk have moved, so require a fresh scan.
    state.last_plan = None;
    serde_json::to_value(report).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct UndoBody {
    folder: PathBuf,
    #[serde(default)]
    run_id: Option<String>,
}

fn api_undo(state: &mut UiState, body: UndoBody) -> Result<Value, String> {
    refuse_if_elevated(state)?;
    let report = undo_run(&body.folder, body.run_id.as_deref()).map_err(friendly)?;
    state.last_plan = None;
    serde_json::to_value(report).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct HistoryBody {
    folder: PathBuf,
}

fn api_history(body: HistoryBody) -> Result<Value, String> {
    let root = safaai_core::safety::validate_target_root(&body.folder).map_err(friendly)?;
    match Journal::open_existing(&root) {
        Ok(journal) => {
            let runs = journal.list_runs().map_err(friendly)?;
            Ok(json!({ "runs": runs }))
        }
        Err(SafaaiError::JournalNotFound(_)) => Ok(json!({ "runs": [] })),
        Err(e) => Err(friendly(e)),
    }
}

/// Opens the dashboard in the user's default browser. Best effort: the URL is printed regardless.
fn open_in_browser(url: &str) {
    #[cfg(windows)]
    let result = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn()
        .map(|_| ());
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("open")
        .arg(url)
        .spawn()
        .map(|_| ());
    #[cfg(all(unix, not(target_os = "macos")))]
    let result = std::process::Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map(|_| ());
    #[cfg(not(any(windows, unix)))]
    let result: std::io::Result<()> = Ok(());

    if result.is_err() {
        println!("    (Could not open a browser automatically — copy the link above.)");
    }
}

#[cfg(test)]
fn default_options() -> UiOptions {
    UiOptions {
        port: 0,
        open_browser: true,
        stale_days: safaai_core::DEFAULT_STALE_INSTALLER_DAYS,
        retention_days: safaai_core::DEFAULT_QUARANTINE_DAYS,
        allow_elevated: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> UiState {
        UiState::new("t0ken".into(), 4321, &default_options())
    }

    fn api(path: &str, body: &str) -> ApiRequest {
        ApiRequest {
            method: "POST".into(),
            path: path.into(),
            host: Some("127.0.0.1:4321".into()),
            origin: Some("http://127.0.0.1:4321".into()),
            token: Some("t0ken".into()),
            content_type: Some("application/json".into()),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn rejects_foreign_host_origin_and_bad_tokens() {
        let mut s = state();

        let mut r = api("/api/info", "{}");
        r.host = Some("evil.example:4321".into());
        assert_eq!(handle(&mut s, &r).status, 403, "DNS-rebinding host");

        let mut r = api("/api/info", "{}");
        r.origin = Some("https://evil.example".into());
        assert_eq!(handle(&mut s, &r).status, 403, "cross-origin");

        let mut r = api("/api/info", "{}");
        r.token = None;
        assert_eq!(handle(&mut s, &r).status, 401, "missing token");

        let mut r = api("/api/info", "{}");
        r.token = Some("t0kem".into());
        assert_eq!(handle(&mut s, &r).status, 401, "wrong token");

        let mut r = api("/api/info", "{}");
        r.method = "GET".into();
        assert_eq!(handle(&mut s, &r).status, 405, "API requires POST");

        let mut r = api("/api/info", "{}");
        r.content_type = Some("text/plain".into());
        assert_eq!(
            handle(&mut s, &r).status,
            415,
            "CORS-simple content type refused"
        );

        assert_eq!(handle(&mut s, &api("/api/info", "{}")).status, 200);
    }

    #[test]
    fn static_assets_need_no_token_but_still_check_host() {
        let mut s = state();
        let page = ApiRequest {
            method: "GET".into(),
            path: "/".into(),
            host: Some("localhost:4321".into()),
            ..Default::default()
        };
        let resp = handle(&mut s, &page);
        assert_eq!(resp.status, 200);
        assert!(String::from_utf8_lossy(&resp.body).contains("<title>"));

        let rebinding = ApiRequest {
            host: Some("attacker.test:4321".into()),
            ..page
        };
        assert_eq!(handle(&mut s, &rebinding).status, 403);
    }

    #[test]
    fn apply_requires_a_matching_scan() {
        let mut s = state();
        let resp = handle(&mut s, &api("/api/apply", r#"{"folder":"."}"#));
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8_lossy(&resp.body).contains("Scan a folder first"));
    }

    #[test]
    fn shutdown_is_token_protected() {
        let mut s = state();
        let mut r = api("/api/shutdown", "{}");
        r.token = None;
        assert!(!handle(&mut s, &r).shutdown);
        assert!(handle(&mut s, &api("/api/shutdown", "{}")).shutdown);
    }
}
