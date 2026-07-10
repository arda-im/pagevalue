// © 2025 Arda Tezjon <coder@arda.im>
// Licensed under the Apache License, Version 2.0.
//
// pagevalue — a cookieless, transparent web analytics beacon.
//
// Design (inspired by Plausible's daily-salt approach, shrunk to one file):
//   - No cookies, no localStorage, no fingerprinting, no third parties.
//   - A visitor is hash(daily_salt + ip + user_agent), truncated. The salt is
//     derived from the date, so at midnight UTC yesterday's visitors become
//     unlinkable to today's — by construction, not by promise.
//   - The pixel is named /pixel.gif on purpose: blockable by anyone who wants
//     to block it. Global Privacy Control (Sec-GPC) and DNT are honored by
//     not computing a visitor hash at all.
//   - Storage is day-partitioned JSONL files. No database. Read it with jq.
//   - /go/<src>/<slug> logs an attributed click and 302-redirects, for
//     self-attributing short links (e.g. /go/ln/my-post for LinkedIn).
//
// Configuration (environment):
//   PV_PORT           listen port                      (default 8899)
//   PV_DATA_DIR       where JSONL files go             (default ./data)
//   PV_SEED           random string, generated once at install; keeps the
//                     daily salt unguessable            (required)
//   PV_REDIRECT_BASE  e.g. https://arda.im/blog        (required for /go)
//   PV_SOURCES        comma list of allowed sources    (default ln,yt,nl,x)

use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

// 1x1 transparent GIF.
const GIF: [u8; 43] = [
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

const BOT_MARKERS: &[&str] = &[
    "bot", "crawl", "spider", "preview", "fetch", "monitor", "curl", "wget", "python-requests",
    "headless", "lighthouse", "scan",
];

struct App {
    data_dir: PathBuf,
    seed: String,
    redirect_base: String,
    sources: Vec<String>,
    // (day, open file) — reopened when the day rolls over.
    sink: Mutex<Option<(String, File)>>,
}

impl App {
    fn write_line(&self, value: &serde_json::Value) {
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let mut guard = self.sink.lock().unwrap();
        let reopen = match guard.as_ref() {
            Some((open_day, _)) => *open_day != day,
            None => true,
        };
        if reopen {
            let path = self.data_dir.join(format!("{day}.jsonl"));
            match OpenOptions::new().create(true).append(true).open(&path) {
                Ok(file) => *guard = Some((day, file)),
                Err(err) => {
                    eprintln!("pagevalue: cannot open {}: {err}", path.display());
                    return;
                }
            }
        }
        if let Some((_, file)) = guard.as_mut() {
            let _ = writeln!(file, "{value}");
        }
    }

    /// hash(date-derived salt + ip + ua), truncated to 16 hex chars.
    /// The salt changes at midnight UTC; nothing links a visitor across days.
    fn visitor(&self, ip: &str, ua: &str) -> String {
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let salt = hex(&Sha256::digest(format!("{}{}", self.seed, day)));
        hex(&Sha256::digest(format!("{salt}{ip}{ua}")))[..16].to_string()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn client_ip(headers: &HeaderMap, peer: SocketAddr) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| peer.ip().to_string())
}

fn privacy_signal(headers: &HeaderMap) -> bool {
    let set = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim() == "1")
            .unwrap_or(false)
    };
    set("sec-gpc") || set("dnt")
}

fn is_bot(ua: &str) -> bool {
    let ua = ua.to_lowercase();
    BOT_MARKERS.iter().any(|marker| ua.contains(marker))
}

fn record(
    app: &App,
    kind: &str,
    headers: &HeaderMap,
    peer: SocketAddr,
    fields: serde_json::Value,
) {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = client_ip(headers, peer);
    // GPC/DNT: no visitor hash at all — the hit stays an anonymous count.
    let visitor = if privacy_signal(headers) {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(app.visitor(&ip, ua))
    };
    let mut line = serde_json::json!({
        "ts": Utc::now().to_rfc3339(),
        "kind": kind,
        "visitor": visitor,
        "bot": is_bot(ua),
    });
    for (key, value) in fields.as_object().into_iter().flatten() {
        line[key] = value.clone();
    }
    app.write_line(&line);
}

// GET /pixel.gif?p=<path>&r=<referrer>&w=<viewport-w>&l=<lang>&us=<utm_source>&um=<utm_medium>&uc=<utm_campaign>
async fn pixel(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let field = |key: &str| query.get(key).cloned().unwrap_or_default();
    record(
        &app,
        "view",
        &headers,
        peer,
        serde_json::json!({
            "path": field("p"),
            "ref": field("r"),
            "vw": field("w"),
            "lang": field("l"),
            "utm_source": field("us"),
            "utm_medium": field("um"),
            "utm_campaign": field("uc"),
        }),
    );
    (
        [
            (header::CONTENT_TYPE, "image/gif"),
            (header::CACHE_CONTROL, "no-store, private"),
        ],
        GIF.to_vec(),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
struct Hit {
    kind: String,
    path: String,
    #[serde(default)]
    dur: u64,
}

// POST /hit — sendBeacon target for read-time pings: {"kind":"time","path":"/blog/x/","dur":74}
async fn hit(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Hit>,
) -> StatusCode {
    if body.kind != "time" || body.dur > 60 * 60 * 24 {
        return StatusCode::BAD_REQUEST;
    }
    record(
        &app,
        "time",
        &headers,
        peer,
        serde_json::json!({ "path": body.path, "dur": body.dur }),
    );
    StatusCode::NO_CONTENT
}

// GET /go/<src>/<slug> — log an attributed click, temporary-redirect (307) to
// the canonical page. Temporary on purpose: a 301 gets cached, and cached
// redirects stop being counted.
async fn go(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((src, slug)): Path<(String, String)>,
) -> Response {
    let slug_ok = !slug.is_empty()
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !app.sources.contains(&src) || !slug_ok {
        return StatusCode::NOT_FOUND.into_response();
    }
    record(
        &app,
        "redirect",
        &headers,
        peer,
        serde_json::json!({ "src": src, "slug": slug }),
    );
    Redirect::temporary(&format!("{}/{}/", app.redirect_base, slug)).into_response()
}

async fn healthz() -> &'static str {
    "ok\n"
}

#[tokio::main]
async fn main() {
    let env = |key: &str| std::env::var(key).ok();
    let seed = env("PV_SEED").unwrap_or_else(|| {
        eprintln!("pagevalue: PV_SEED is required (any long random string, generated once)");
        std::process::exit(2);
    });
    let data_dir = PathBuf::from(env("PV_DATA_DIR").unwrap_or_else(|| "./data".into()));
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    let app = Arc::new(App {
        data_dir,
        seed,
        redirect_base: env("PV_REDIRECT_BASE")
            .unwrap_or_else(|| "https://example.com/blog".into())
            .trim_end_matches('/')
            .to_string(),
        sources: env("PV_SOURCES")
            .unwrap_or_else(|| "ln,yt,nl,x".into())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        sink: Mutex::new(None),
    });

    let port: u16 = env("PV_PORT").and_then(|p| p.parse().ok()).unwrap_or(8899);
    let router = Router::new()
        .route("/pixel.gif", get(pixel))
        .route("/hit", post(hit))
        .route("/go/{src}/{slug}", get(go))
        .route("/healthz", get(healthz))
        .with_state(app);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("pagevalue listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("serve");
}
