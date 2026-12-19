//! `GET`/`POST /cti/extract`: CTI items of one page (feature `cti`).
//!
//! The page goes through the shared checked reader (public destinations,
//! robots.txt, body cap), the limiter applies like on `/extract`, and an
//! optional `cti.api_token` guards the route because a check writes to the
//! deduplication store.

use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::sync::Semaphore;

use super::AppState;
use super::extract_api::{error, strict_flag};
use super::limiter::ClientAddr;
use crate::cti::{CtiReport, ExtractOptions};

/// CTI checks in flight: each may start a browser.
static CTI_REQUESTS: Semaphore = Semaphore::const_new(2);
const PERMIT_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Stix2,
    Wazuh,
}

impl Format {
    fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            None | Some("" | "json") => Ok(Self::Json),
            Some("stix2" | "stix" | "stix2.1") => Ok(Self::Stix2),
            Some("wazuh" | "ndjson") => Ok(Self::Wazuh),
            Some(_) => Err("format must be json, stix2 or wazuh".into()),
        }
    }
}

/// Query string of `GET /cti/extract`; flags take the usual spellings.
#[derive(Debug, Deserialize)]
pub struct CtiQuery {
    pub url: Option<String>,
    pub format: Option<String>,
    pub force_refresh: Option<String>,
    pub render_js: Option<String>,
    /// Keep only items never reported before.
    pub only_new: Option<String>,
    /// `0` for a dry run that leaves the store unchanged (default `1`).
    pub record: Option<String>,
    /// With `format=stix2`: answer the bare bundle, for OpenCTI imports.
    pub bundle_only: Option<String>,
}

/// JSON body of `POST /cti/extract`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtiBody {
    pub url: Option<String>,
    pub format: Option<String>,
    #[serde(default)]
    pub force_refresh: bool,
    #[serde(default)]
    pub render_js: bool,
    #[serde(default)]
    pub only_new: bool,
    pub record: Option<bool>,
    #[serde(default)]
    pub bundle_only: bool,
}

struct Request {
    url: String,
    format: Format,
    options: ExtractOptions,
    only_new: bool,
    bundle_only: bool,
}

impl TryFrom<CtiQuery> for Request {
    type Error = String;

    fn try_from(query: CtiQuery) -> Result<Self, String> {
        let url = super::scrape_api::scrape_url(&query.url).map_err(str::to_string)?;
        let flag = |name: &str, value: &Option<String>| strict_flag(name, value.as_deref());
        let record = match query.record.as_deref() {
            None => true,
            value => strict_flag("record", value)?,
        };
        Ok(Self {
            url,
            format: Format::parse(query.format.as_deref())?,
            options: ExtractOptions {
                render_js: flag("render_js", &query.render_js)?,
                force_refresh: flag("force_refresh", &query.force_refresh)?,
                record,
            },
            only_new: flag("only_new", &query.only_new)?,
            bundle_only: flag("bundle_only", &query.bundle_only)?,
        })
    }
}

impl TryFrom<CtiBody> for Request {
    type Error = String;

    fn try_from(body: CtiBody) -> Result<Self, String> {
        Ok(Self {
            url: super::scrape_api::scrape_url(&body.url).map_err(str::to_string)?,
            format: Format::parse(body.format.as_deref())?,
            options: ExtractOptions {
                render_js: body.render_js,
                force_refresh: body.force_refresh,
                record: body.record.unwrap_or(true),
            },
            only_new: body.only_new,
            bundle_only: body.bundle_only,
        })
    }
}

/// Whether the request carries the configured bearer token.
fn authorized(expected: &str, headers: &HeaderMap) -> bool {
    if expected.is_empty() {
        return true;
    }
    let Some(given) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    let (given, expected) = (given.trim().as_bytes(), expected.as_bytes());
    given.len() == expected.len()
        && given
            .iter()
            .zip(expected)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

pub async fn extract_get(
    State(state): State<AppState>,
    peer: ClientAddr,
    headers: HeaderMap,
    Query(query): Query<CtiQuery>,
) -> Response {
    match Request::try_from(query) {
        Ok(request) => run(state, peer, headers, request).await,
        Err(message) => error(StatusCode::BAD_REQUEST, &message),
    }
}

pub async fn extract_post(
    State(state): State<AppState>,
    peer: ClientAddr,
    headers: HeaderMap,
    body: Result<Json<CtiBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let body = match body {
        Ok(Json(body)) => body,
        Err(rejection) => return error(rejection.status(), &rejection.body_text()),
    };
    match Request::try_from(body) {
        Ok(request) => run(state, peer, headers, request).await,
        Err(message) => error(StatusCode::BAD_REQUEST, &message),
    }
}

async fn run(state: AppState, peer: ClientAddr, headers: HeaderMap, request: Request) -> Response {
    let collector = match &state.cti {
        None => {
            return error(
                StatusCode::NOT_FOUND,
                "CTI collection is disabled (set cti.enabled = true)",
            );
        }
        Some(Err(message)) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("CTI collection is unavailable: {message}"),
            );
        }
        Some(Ok(collector)) => collector.clone(),
    };
    if !authorized(&collector.settings().api_token, &headers) {
        let mut response = error(StatusCode::UNAUTHORIZED, "a valid bearer token is required");
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        return response;
    }
    if let Some(response) = super::handlers::limiter_response(
        &state,
        "json",
        state.limiter.check(peer.0, &headers, "json"),
    ) {
        return response;
    }
    let Ok(Ok(_permit)) = tokio::time::timeout(PERMIT_WAIT, CTI_REQUESTS.acquire()).await else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "the server is too busy");
    };
    let report = match collector.extract(&request.url, request.options).await {
        Ok(report) => report,
        Err(message) => return error(StatusCode::BAD_GATEWAY, &message),
    };
    respond(report, &request)
}

fn respond(report: CtiReport, request: &Request) -> Response {
    let report = if request.only_new {
        report.only_new()
    } else {
        report
    };
    match request.format {
        Format::Json => Json(report).into_response(),
        Format::Stix2 => {
            let report = report.with_stix();
            if request.bundle_only {
                Json(report.stix_bundle.unwrap_or_default()).into_response()
            } else {
                Json(report).into_response()
            }
        }
        Format::Wazuh => (
            [(header::CONTENT_TYPE, "application/x-ndjson")],
            report.wazuh_events(),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(text: &str) -> Result<Request, String> {
        let uri = format!("/cti/extract?{text}").parse().unwrap();
        let Query(query) = Query::<CtiQuery>::try_from_uri(&uri).unwrap();
        Request::try_from(query)
    }

    #[test]
    fn query_flags_and_formats_are_parsed() {
        let request =
            query("url=https://example.com/&format=stix2&render_js=1&force_refresh=true").unwrap();
        assert_eq!(request.format, Format::Stix2);
        assert!(request.options.render_js);
        assert!(request.options.force_refresh);
        assert!(request.options.record);
        assert!(
            !query("url=https://example.com/&record=0")
                .unwrap()
                .options
                .record
        );
        assert!(query("url=https://example.com/&format=xml").is_err());
        assert!(query("url=https://example.com/&render_js=maybe").is_err());
        assert!(query("url=file:///etc/passwd").is_err());
        assert!(query("format=json").is_err());
    }

    #[test]
    fn the_token_is_checked_when_configured() {
        let mut headers = HeaderMap::new();
        assert!(authorized("", &headers));
        assert!(!authorized("s3cret", &headers));
        headers.insert(header::AUTHORIZATION, "Bearer wrong!".parse().unwrap());
        assert!(!authorized("s3cret", &headers));
        headers.insert(header::AUTHORIZATION, "Bearer s3cret".parse().unwrap());
        assert!(authorized("s3cret", &headers));
    }

    mod end_to_end {
        use std::net::SocketAddr;

        use axum::body::Body;
        use axum::http::{Request as HttpRequest, StatusCode};
        use axum::response::Html;
        use base64::Engine;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        use crate::aggregator::Searcher;
        use crate::fetch::PageReader;
        use crate::settings::Settings;
        use crate::web::{AppState, router};

        const STATIC_PAGE: &str = "<html><head><title>Argus feed</title></head><body>\
            <p>Oracle WebLogic Server CVE-2017-10271 is exploited in the wild.</p>\
            <table><tr><th>SHA256</th><th>Family</th></tr>\
            <tr><td>9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08</td><td>Lumma</td></tr></table>\
            </body></html>";
        const RENDERED_PAGE: &str = "<html><body><table>\
            <tr><th>Date</th><th>Victim</th><th>Country</th><th>Type</th><th>Scale</th></tr>\
            <tr><td>2026-12-18</td><td>Federal Public Service Finance</td><td>Belgium</td><td>data breach</td><td>approx. 600,000 records</td></tr>\
            </table></body></html>";

        async fn feed() -> SocketAddr {
            let app = axum::Router::new()
                .route(
                    "/robots.txt",
                    axum::routing::get(|| async { "User-agent: *\nAllow: /\n" }),
                )
                .route("/feed", axum::routing::get(|| async { Html(STATIC_PAGE) }))
                .route(
                    "/tracker",
                    axum::routing::get(|| async { Html("<div id=root></div>") }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            address
        }

        /// A page renderer speaking the helper's protocol that answers
        /// `RENDERED_PAGE` whatever it is given.
        fn fake_renderer() -> Vec<String> {
            let body = base64::engine::general_purpose::STANDARD.encode(RENDERED_PAGE);
            vec![
                "sh".into(),
                "-c".into(),
                format!("read -r _; printf '{{\"type\":\"html\",\"body\":\"{body}\"}}\\n'"),
            ]
        }

        fn state(
            address: SocketAddr,
            directory: &std::path::Path,
            configure: impl FnOnce(&mut Settings),
        ) -> AppState {
            let mut settings = Settings::defaults();
            settings.search.wikipedia_index_path = String::new();
            settings.search.local_index_path = String::new();
            settings.server.limiter = crate::settings::LimiterSettings::Enabled(false);
            settings.cti.enabled = true;
            settings.cti.db_path = directory.join("cti.db").display().to_string();
            configure(&mut settings);
            let mut searcher = Searcher::new(settings.clone()).unwrap();
            searcher.page_reader =
                PageReader::new(&settings.outgoing, &[("feed.test".into(), address)])
                    .unwrap()
                    .with_renderer(
                        settings.search.page_renderer_command.clone(),
                        settings.search.page_renderer_fallback,
                    );
            AppState::new(searcher)
        }

        async fn send(state: &AppState, request: HttpRequest<Body>) -> (StatusCode, String) {
            let response = router(state.clone()).oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8(bytes.to_vec()).unwrap())
        }

        async fn get(state: &AppState, uri: &str) -> (StatusCode, serde_json::Value) {
            let (status, body) = send(
                state,
                HttpRequest::builder().uri(uri).body(Body::empty()).unwrap(),
            )
            .await;
            (
                status,
                serde_json::from_str(&body).unwrap_or_else(|_| panic!("{body}")),
            )
        }

        #[tokio::test]
        async fn a_second_check_reports_nothing_new() {
            let address = feed().await;
            let directory = tempfile::tempdir().unwrap();
            let state = state(address, directory.path(), |_| {});
            let url = format!("http://feed.test:{}/feed", address.port());
            let (status, first) = get(&state, &format!("/cti/extract?url={url}")).await;
            assert_eq!(status, StatusCode::OK, "{first}");
            assert_eq!(first["total_items_count"], 2, "{first}");
            assert_eq!(first["new_items_count"], 2);
            assert_eq!(first["first_check"], true);
            assert_eq!(first["cves"][0]["vendor"], "Oracle");
            assert_eq!(first["iocs"][0]["type"], "sha256");
            assert_eq!(first["iocs"][0]["context"], "Family: Lumma");

            // Within cache_seconds the same report comes back...
            let (_, cached) = get(&state, &format!("/cti/extract?url={url}")).await;
            assert_eq!(cached["cached"], true);
            assert_eq!(cached["new_items_count"], 2);
            // ...and a forced refresh compares with the store.
            let (_, second) = get(&state, &format!("/cti/extract?url={url}&force_refresh=1")).await;
            assert_eq!(second["new_items_count"], 0, "{second}");
            assert_eq!(second["changed"], false);
            assert_eq!(second["fingerprint"], first["fingerprint"]);
            let (_, only_new) = get(
                &state,
                &format!("/cti/extract?url={url}&force_refresh=1&only_new=1"),
            )
            .await;
            assert_eq!(only_new["iocs"].as_array().unwrap().len(), 0);
        }

        #[tokio::test]
        async fn post_answers_stix_bundles_and_wazuh_events() {
            let address = feed().await;
            let directory = tempfile::tempdir().unwrap();
            let state = state(address, directory.path(), |_| {});
            let url = format!("http://feed.test:{}/feed", address.port());
            let post = |body: serde_json::Value| {
                HttpRequest::builder()
                    .method("POST")
                    .uri("/cti/extract")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            };
            let (status, body) = send(
                &state,
                post(serde_json::json!({"url": url, "format": "stix2", "bundle_only": true, "record": false})),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let bundle: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(bundle["type"], "bundle");
            let types: Vec<&str> = bundle["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|object| object["type"].as_str().unwrap())
                .collect();
            for kind in [
                "identity",
                "indicator",
                "vulnerability",
                "software",
                "relationship",
                "report",
            ] {
                assert!(types.contains(&kind), "{kind} missing from {types:?}");
            }

            let (status, events) = send(
                &state,
                post(serde_json::json!({"url": url, "format": "wazuh", "force_refresh": true})),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let lines: Vec<serde_json::Value> = events
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(lines.len(), 2);
            // The stix2 request was a dry run, so the items are still new.
            assert!(
                lines
                    .iter()
                    .all(|event| event["rustxng_cti"]["is_new"] == true)
            );

            let (status, _) = send(
                &state,
                post(serde_json::json!({"url": url, "colour": "red"})),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        }

        #[tokio::test]
        async fn render_js_uses_the_renderer_and_falls_back_without_one() {
            let address = feed().await;
            let directory = tempfile::tempdir().unwrap();
            let url = format!("http://feed.test:{}/tracker", address.port());

            let plain = state(address, directory.path(), |_| {});
            let (status, report) =
                get(&plain, &format!("/cti/extract?url={url}&render_js=1")).await;
            assert_eq!(status, StatusCode::OK, "{report}");
            assert_eq!(report["rendered"], false);
            assert!(
                report["warnings"][0]
                    .as_str()
                    .unwrap()
                    .contains("no page renderer"),
                "{report}"
            );

            let other = tempfile::tempdir().unwrap();
            let rendering = state(address, other.path(), |settings| {
                settings.search.page_renderer_command = fake_renderer();
            });
            let (_, report) = get(&rendering, &format!("/cti/extract?url={url}&render_js=1")).await;
            assert_eq!(report["rendered"], true, "{report}");
            assert_eq!(
                report["incidents"][0]["victim"],
                "Federal Public Service Finance"
            );
            assert_eq!(report["incidents"][0]["severity"], "high");
            // Without render_js the configured renderer is not started.
            let (_, report) = get(&rendering, &format!("/cti/extract?url={url}")).await;
            assert_eq!(report["rendered"], false);
            assert!(report["incidents"].as_array().unwrap().is_empty());
        }

        #[tokio::test]
        async fn disabled_unauthorised_and_private_requests_are_refused() {
            let address = feed().await;
            let directory = tempfile::tempdir().unwrap();
            let url = format!("http://feed.test:{}/feed", address.port());
            let disabled = state(address, directory.path(), |settings| {
                settings.cti.enabled = false
            });
            let (status, _) = get(&disabled, &format!("/cti/extract?url={url}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            let guarded = state(address, directory.path(), |settings| {
                settings.cti.api_token = "s3cret".into();
            });
            let (status, _) = get(&guarded, &format!("/cti/extract?url={url}")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            let (status, _) = send(
                &guarded,
                HttpRequest::builder()
                    .uri(format!("/cti/extract?url={url}"))
                    .header("authorization", "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK);

            // Destination checks still apply: loopback is not a public page.
            let other = tempfile::tempdir().unwrap();
            let open = state(address, other.path(), |_| {});
            let (status, body) = get(
                &open,
                &format!("/cti/extract?url=http://127.0.0.1:{}/feed", address.port()),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        }
    }
}
