//! Threat-intelligence collection: fetch a page, extract CVEs, indicators and
//! incidents, tell new items from those already reported, and export them
//! for OpenCTI (STIX 2.1) or Wazuh (NDJSON events).
//!
//! - [`parser`]: markup → items (pure).
//! - [`db`]: SQLite store of item fingerprints (delta tracking).
//! - [`stix`]: STIX 2.1 bundle.
//! - [`scheduler`]: optional background polling of `[[cti.targets]]` with
//!   webhook alerts.
//!
//! Pages are read through the shared [`PageReader`], so the usual guards
//! apply: public destinations only, robots.txt on every hop, the body cap,
//! and the optional JavaScript renderer (`search.page_renderer_command`),
//! which runs only when a request or target sets `render_js`.

pub mod db;
pub mod parser;
pub mod scheduler;
pub mod stix;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::fetch::{AcceptLanguage, PageReader};
use crate::settings::CtiSettings;
use parser::{Cve, Incident, Ioc};

/// Most reports kept in the short-lived report cache.
const MAX_CACHED_REPORTS: usize = 64;
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(15);
/// Items listed per kind in a webhook's text summary.
const WEBHOOK_TEXT_ITEMS: usize = 10;

/// The answer of `/cti/extract` and the payload of scheduled checks.
#[derive(Debug, Clone, Serialize)]
pub struct CtiReport {
    pub source_url: String,
    /// Where the page was finally served from, after redirects.
    pub final_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// When the page was read (RFC 3339 UTC).
    pub timestamp: String,
    /// SHA-256 over the page's item fingerprints: equal when the page lists
    /// the same items, whatever changed in its layout.
    pub fingerprint: String,
    /// Whether the page differs from the previous check (`None` on the
    /// first check, or when the report was not recorded).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    /// No earlier check of this source was recorded.
    pub first_check: bool,
    pub rendered: bool,
    /// Served from the report cache (see `cti.cache_seconds`).
    pub cached: bool,
    pub new_items_count: usize,
    pub total_items_count: usize,
    pub cves: Vec<Cve>,
    pub iocs: Vec<Ioc>,
    pub incidents: Vec<Incident>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stix_bundle: Option<serde_json::Value>,
}

impl CtiReport {
    /// Keeps only the items not reported before.
    pub fn only_new(mut self) -> Self {
        self.cves.retain(|item| item.is_new);
        self.iocs.retain(|item| item.is_new);
        self.incidents.retain(|item| item.is_new);
        self
    }

    /// Adds the STIX 2.1 bundle of the report's items.
    pub fn with_stix(mut self) -> Self {
        self.stix_bundle = Some(stix::bundle(&self));
        self
    }

    /// One JSON event per item, newline-delimited, for Wazuh's `json`
    /// log format (or any SIEM reading NDJSON).
    pub fn wazuh_events(&self) -> String {
        let source = |extra: serde_json::Value| {
            let mut event = serde_json::json!({
                "timestamp": self.timestamp,
                "integration": "rustxng-cti",
                "rustxng_cti": {
                    "source_url": self.source_url,
                    "source_title": self.title,
                },
            });
            if let (Some(target), Some(extra)) =
                (event["rustxng_cti"].as_object_mut(), extra.as_object())
            {
                target.extend(extra.clone());
            }
            event.to_string()
        };
        let mut lines = Vec::new();
        for cve in &self.cves {
            lines.push(source(serde_json::json!({
                "kind": "cve",
                "value": cve.cve_id,
                "cve_id": cve.cve_id,
                "vendor": cve.vendor,
                "product": cve.product,
                "cvss": cve.cvss,
                "severity": cve.severity,
                "exploited": cve.exploited,
                "context": cve.context,
                "is_new": cve.is_new,
                "fingerprint": cve.fingerprint,
            })));
        }
        for ioc in &self.iocs {
            lines.push(source(serde_json::json!({
                "kind": "ioc",
                "value": ioc.value,
                "ioc_type": ioc.ioc_type,
                "description": ioc.description,
                "context": ioc.context,
                "is_new": ioc.is_new,
                "fingerprint": ioc.fingerprint,
            })));
        }
        for incident in &self.incidents {
            lines.push(source(serde_json::json!({
                "kind": "incident",
                "value": incident.victim,
                "victim": incident.victim,
                "date": incident.date,
                "country": incident.country,
                "sector": incident.sector,
                "attack_type": incident.attack_type,
                "scale": incident.scale,
                "severity": incident.severity,
                "severity_source": incident.severity_source,
                "is_new": incident.is_new,
                "fingerprint": incident.fingerprint,
            })));
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }

    /// A short human summary of the new items, for chat webhooks.
    pub fn summary(&self, target: &str) -> String {
        let mut lines = vec![format!(
            "[RustXNG CTI] {target}: {} new of {} items — {}",
            self.new_items_count, self.total_items_count, self.source_url
        )];
        let mut push = |label: &str, items: Vec<String>| {
            if items.is_empty() {
                return;
            }
            let more = items.len().saturating_sub(WEBHOOK_TEXT_ITEMS);
            let mut shown: Vec<String> = items.into_iter().take(WEBHOOK_TEXT_ITEMS).collect();
            if more > 0 {
                shown.push(format!("… and {more} more"));
            }
            lines.push(format!("{label}:\n- {}", shown.join("\n- ")));
        };
        push(
            "CVEs",
            self.cves
                .iter()
                .filter(|cve| cve.is_new)
                .map(|cve| {
                    let affected = [cve.vendor.as_deref(), cve.product.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" ");
                    let exploited = if cve.exploited { " [exploited]" } else { "" };
                    if affected.is_empty() {
                        format!("{}{exploited}", cve.cve_id)
                    } else {
                        format!("{} ({affected}){exploited}", cve.cve_id)
                    }
                })
                .collect(),
        );
        push(
            "Incidents",
            self.incidents
                .iter()
                .filter(|incident| incident.is_new)
                .map(|incident| {
                    let details = [
                        incident.date.as_deref(),
                        incident.country.as_deref(),
                        incident.attack_type.as_deref(),
                        incident.scale.as_deref(),
                        incident.severity.map(parser::Severity::as_str),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" · ");
                    format!("{} — {details}", incident.victim)
                })
                .collect(),
        );
        push(
            "IOCs",
            self.iocs
                .iter()
                .filter(|ioc| ioc.is_new)
                .map(|ioc| format!("{} {}", ioc.ioc_type.as_str(), ioc.value))
                .collect(),
        );
        lines.join("\n")
    }
}

/// Per-request choices.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExtractOptions {
    pub render_js: bool,
    /// Skip the report cache and read the page again.
    pub force_refresh: bool,
    /// Remember the items as seen. Off is a dry run: items are still
    /// compared with the store but the store is left unchanged.
    pub record: bool,
}

/// Fetches, extracts and deduplicates; shared by the endpoint and the
/// scheduler.
pub struct Collector {
    reader: PageReader,
    settings: CtiSettings,
    store: Option<Arc<db::Store>>,
    cache: Mutex<HashMap<(String, bool), (Instant, CtiReport)>>,
    webhook: reqwest::Client,
}

impl Collector {
    /// Opens the store named by `cti.db_path` (when deduplicating).
    pub fn from_settings(settings: &CtiSettings, reader: PageReader) -> Result<Self, String> {
        let store = if settings.deduplicate {
            Some(Arc::new(db::Store::open(Path::new(&settings.db_path))?))
        } else {
            None
        };
        Self::with_store(settings.clone(), reader, store)
    }

    pub fn with_store(
        settings: CtiSettings,
        reader: PageReader,
        store: Option<Arc<db::Store>>,
    ) -> Result<Self, String> {
        let webhook = reqwest::Client::builder()
            .timeout(WEBHOOK_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rustxng-cti/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self {
            reader,
            settings,
            store,
            cache: Mutex::new(HashMap::new()),
            webhook,
        })
    }

    pub fn settings(&self) -> &CtiSettings {
        &self.settings
    }

    pub fn can_render(&self) -> bool {
        self.reader.can_render()
    }

    fn cached(&self, key: &(String, bool)) -> Option<CtiReport> {
        let ttl = Duration::from_secs(self.settings.cache_seconds);
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let (stored, report) = cache.get(key)?;
        (stored.elapsed() < ttl).then(|| CtiReport {
            cached: true,
            ..report.clone()
        })
    }

    fn remember(&self, key: (String, bool), report: &CtiReport) {
        if self.settings.cache_seconds == 0 {
            return;
        }
        let ttl = Duration::from_secs(self.settings.cache_seconds);
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.retain(|_, (stored, _)| stored.elapsed() < ttl);
        if cache.len() >= MAX_CACHED_REPORTS {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (stored, _))| *stored)
                .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(key, (Instant::now(), report.clone()));
    }

    /// Reads `url` and reports its items, marking those never seen before.
    pub async fn extract(&self, url: &str, options: ExtractOptions) -> Result<CtiReport, String> {
        let key = (url.to_string(), options.render_js);
        if !options.force_refresh
            && let Some(report) = self.cached(&key)
        {
            return Ok(report);
        }
        let markup = self
            .reader
            .markup(url, &AcceptLanguage::default(), options.render_js)
            .await?;
        let timestamp = crate::evidence::now_rfc3339();
        let final_url = url::Url::parse(&markup.final_url)
            .map_err(|_| "the page answered from an invalid address".to_string())?;
        let parse_options = parser::ParseOptions {
            ignore_domains: self.settings.ignore_domains.clone(),
        };
        let html = markup.html;
        let page_url = final_url.clone();
        let extraction =
            crate::content::run_parser(move || parser::extract(&html, &page_url, &parse_options))
                .await?;

        let mut warnings = extraction.warnings;
        if let Some(error) = &markup.render_error {
            warnings.insert(
                0,
                format!("render_js was requested but the static markup was used: {error}"),
            );
        }
        let mut report = CtiReport {
            source_url: url.to_string(),
            final_url: markup.final_url,
            title: extraction.title,
            fingerprint: String::new(),
            timestamp,
            changed: None,
            first_check: true,
            rendered: markup.rendered,
            cached: false,
            new_items_count: 0,
            total_items_count: 0,
            cves: extraction.cves,
            iocs: extraction.iocs,
            incidents: extraction.incidents,
            truncated: extraction.truncated,
            warnings,
            stix_bundle: None,
        };
        report.total_items_count = report.cves.len() + report.iocs.len() + report.incidents.len();
        report.fingerprint = page_fingerprint(&report);
        self.deduplicate(&mut report, options.record).await?;
        report.new_items_count = report.cves.iter().filter(|i| i.is_new).count()
            + report.iocs.iter().filter(|i| i.is_new).count()
            + report.incidents.iter().filter(|i| i.is_new).count();
        if report.total_items_count == 0 && report.warnings.is_empty() {
            report
                .warnings
                .push("no CVEs, indicators or incident records were found on the page".to_string());
        }
        self.remember(key, &report);
        Ok(report)
    }

    async fn deduplicate(&self, report: &mut CtiReport, record: bool) -> Result<(), String> {
        let Some(store) = self.store.clone() else {
            for cve in &mut report.cves {
                cve.is_new = true;
            }
            for ioc in &mut report.iocs {
                ioc.is_new = true;
            }
            for incident in &mut report.incidents {
                incident.is_new = true;
            }
            return Ok(());
        };
        let items = report_items(report);
        let source = report.source_url.clone();
        let page = report.fingerprint.clone();
        let now = report.timestamp.clone();
        let (unseen, previous) = tokio::task::spawn_blocking(move || {
            let fingerprints: Vec<&str> = items.iter().map(|(fp, _, _)| fp.as_str()).collect();
            let unseen = store.unseen(&fingerprints)?;
            let previous = if record {
                store.record(&source, &page, &seen_items(&items), &now)?
            } else {
                store.source_state(&source)?
            };
            Ok::<_, String>((unseen, previous))
        })
        .await
        .map_err(|_| "the CTI store could not be read".to_string())??;
        let mut unseen = unseen.into_iter();
        for cve in &mut report.cves {
            cve.is_new = unseen.next().unwrap_or(true);
        }
        for ioc in &mut report.iocs {
            ioc.is_new = unseen.next().unwrap_or(true);
        }
        for incident in &mut report.incidents {
            incident.is_new = unseen.next().unwrap_or(true);
        }
        report.first_check = previous.is_none();
        report.changed = previous.map(|state| state.page_fingerprint != report.fingerprint);
        Ok(())
    }

    /// Records a report made with `record: false`, once its alert went out.
    pub async fn commit(&self, report: &CtiReport) -> Result<(), String> {
        let Some(store) = self.store.clone() else {
            return Ok(());
        };
        let items = report_items(report);
        let source = report.source_url.clone();
        let page = report.fingerprint.clone();
        let now = report.timestamp.clone();
        tokio::task::spawn_blocking(move || {
            store
                .record(&source, &page, &seen_items(&items), &now)
                .map(|_| ())
        })
        .await
        .map_err(|_| "the CTI store could not be written".to_string())?
    }

    /// POSTs the report's new items to `cti.webhook_url`, retrying twice.
    ///
    /// The body carries `text` (Mattermost/Slack incoming webhooks show it)
    /// next to the structured report for n8n or a SOAR.
    pub async fn notify(&self, report: &CtiReport, target: &str) -> Result<(), String> {
        let url = self.settings.webhook_url.trim();
        if url.is_empty() {
            return Ok(());
        }
        let body = serde_json::json!({
            "text": report.summary(target),
            "target": target,
            "report": report.clone().only_new(),
        });
        let mut last_error = String::new();
        for attempt in 0..3u32 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
            }
            let mut request = self.webhook.post(url).json(&body);
            if !self.settings.webhook_token.is_empty() {
                request = request.bearer_auth(&self.settings.webhook_token);
            }
            match request.send().await {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) => last_error = format!("webhook answered {}", response.status()),
                Err(error) => last_error = format!("webhook request failed: {error}"),
            }
        }
        Err(last_error)
    }
}

/// `(fingerprint, kind, value)` of every item, in report order.
fn report_items(report: &CtiReport) -> Vec<(String, String, String)> {
    report
        .cves
        .iter()
        .map(|cve| {
            (
                cve.fingerprint.clone(),
                "cve".to_string(),
                cve.cve_id.clone(),
            )
        })
        .chain(report.iocs.iter().map(|ioc| {
            (
                ioc.fingerprint.clone(),
                format!("ioc:{}", ioc.ioc_type.as_str()),
                ioc.value.clone(),
            )
        }))
        .chain(report.incidents.iter().map(|incident| {
            (
                incident.fingerprint.clone(),
                "incident".to_string(),
                incident.victim.clone(),
            )
        }))
        .collect()
}

fn seen_items(items: &[(String, String, String)]) -> Vec<db::SeenItem<'_>> {
    items
        .iter()
        .map(|(fingerprint, kind, value)| db::SeenItem {
            fingerprint,
            kind,
            value,
        })
        .collect()
}

fn page_fingerprint(report: &CtiReport) -> String {
    use sha2::{Digest, Sha256};
    let mut fingerprints: Vec<&str> = report
        .cves
        .iter()
        .map(|item| item.fingerprint.as_str())
        .chain(report.iocs.iter().map(|item| item.fingerprint.as_str()))
        .chain(
            report
                .incidents
                .iter()
                .map(|item| item.fingerprint.as_str()),
        )
        .collect();
    fingerprints.sort_unstable();
    parser::hex(&Sha256::digest(fingerprints.join("\n").as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CtiReport {
        let url = url::Url::parse("https://feed.example.net/").unwrap();
        let extraction = parser::extract(
            "<html><head><title>Tracker</title></head><body>\
             <p>Oracle WebLogic Server CVE-2017-10271 exploited in the wild.</p>\
             <p>Sample 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 calls bad-c2.top</p>\
             <table><tr><th>Date</th><th>Victim</th><th>Country</th><th>Type</th><th>Scale</th></tr>\
             <tr><td>2026-12-18</td><td>Federal Public Service Finance</td><td>Belgium</td><td>data breach</td><td>approx. 600,000 records</td></tr></table>\
             </body></html>",
            &url,
            &parser::ParseOptions::default(),
        );
        let mut report = CtiReport {
            source_url: url.to_string(),
            final_url: url.to_string(),
            title: extraction.title,
            timestamp: "2026-12-19T00:00:00Z".into(),
            fingerprint: String::new(),
            changed: None,
            first_check: true,
            rendered: false,
            cached: false,
            new_items_count: 0,
            total_items_count: 0,
            cves: extraction.cves,
            iocs: extraction.iocs,
            incidents: extraction.incidents,
            truncated: false,
            warnings: Vec::new(),
            stix_bundle: None,
        };
        report.fingerprint = page_fingerprint(&report);
        report
    }

    fn collector(store: Option<Arc<db::Store>>) -> Collector {
        let reader = PageReader::new(&crate::settings::Outgoing::default(), &[]).unwrap();
        Collector::with_store(CtiSettings::default(), reader, store).unwrap()
    }

    #[tokio::test]
    async fn the_second_check_sees_nothing_new() {
        let collector = collector(Some(Arc::new(db::Store::in_memory().unwrap())));
        let mut first = sample();
        collector.deduplicate(&mut first, true).await.unwrap();
        assert!(first.first_check);
        assert!(first.cves.iter().all(|cve| cve.is_new));
        assert!(first.iocs.iter().all(|ioc| ioc.is_new));
        assert!(first.incidents.iter().all(|incident| incident.is_new));
        let mut second = sample();
        collector.deduplicate(&mut second, true).await.unwrap();
        assert!(!second.first_check);
        assert_eq!(second.changed, Some(false));
        assert!(second.cves.iter().all(|cve| !cve.is_new));
        assert!(second.only_new().iocs.is_empty());
    }

    #[tokio::test]
    async fn a_dry_run_leaves_the_store_unchanged() {
        let collector = collector(Some(Arc::new(db::Store::in_memory().unwrap())));
        let mut first = sample();
        collector.deduplicate(&mut first, false).await.unwrap();
        let mut second = sample();
        collector.deduplicate(&mut second, false).await.unwrap();
        assert!(second.cves.iter().all(|cve| cve.is_new));
        assert_eq!(second.changed, None);
    }

    #[tokio::test]
    async fn a_committed_dry_run_counts_as_seen() {
        let collector = collector(Some(Arc::new(db::Store::in_memory().unwrap())));
        let mut first = sample();
        collector.deduplicate(&mut first, false).await.unwrap();
        collector.commit(&first).await.unwrap();
        let mut second = sample();
        collector.deduplicate(&mut second, false).await.unwrap();
        assert!(!second.first_check);
        assert!(second.incidents.iter().all(|incident| !incident.is_new));
    }

    #[tokio::test]
    async fn without_a_store_everything_is_new() {
        let collector = collector(None);
        let mut report = sample();
        collector.deduplicate(&mut report, true).await.unwrap();
        assert!(report.iocs.iter().all(|ioc| ioc.is_new));
    }

    #[test]
    fn the_page_fingerprint_ignores_item_order() {
        let report = sample();
        let mut reversed = report.clone();
        reversed.iocs.reverse();
        reversed.cves.reverse();
        assert_eq!(page_fingerprint(&report), page_fingerprint(&reversed));
    }

    #[test]
    fn wazuh_events_are_one_json_object_per_line() {
        let report = sample();
        let events = report.wazuh_events();
        let lines: Vec<&str> = events.lines().collect();
        let total = report.cves.len() + report.iocs.len() + report.incidents.len();
        assert_eq!(lines.len(), total);
        for line in lines {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(event["integration"], "rustxng-cti");
            assert!(event["rustxng_cti"]["kind"].is_string());
            assert_eq!(
                event["rustxng_cti"]["source_url"],
                "https://feed.example.net/"
            );
        }
    }

    #[test]
    fn the_stix_bundle_links_items_into_a_report() {
        let mut report = sample();
        for cve in &mut report.cves {
            cve.is_new = true;
        }
        let bundle = stix::bundle(&report);
        let objects = bundle["objects"].as_array().unwrap();
        let of_type = |kind: &str| objects.iter().filter(|o| o["type"] == kind).count();
        assert_eq!(of_type("vulnerability"), 1);
        assert_eq!(of_type("indicator"), report.iocs.len());
        assert_eq!(of_type("incident"), 1);
        assert_eq!(of_type("location"), 1);
        assert_eq!(of_type("software"), 1);
        assert_eq!(of_type("report"), 1);
        let report_object = objects.iter().find(|o| o["type"] == "report").unwrap();
        assert_eq!(
            report_object["object_refs"].as_array().unwrap().len(),
            objects.len() - 2
        );
        for object in objects {
            let id = object["id"].as_str().unwrap();
            assert!(id.starts_with(&format!("{}--", object["type"].as_str().unwrap())));
            if object["type"] != "software" {
                assert_eq!(object["spec_version"], "2.1");
            }
        }
        // The same page gives the same identifiers.
        assert_eq!(stix::bundle(&report)["objects"], bundle["objects"]);
    }

    #[test]
    fn the_summary_lists_new_items() {
        let mut report = sample();
        for cve in &mut report.cves {
            cve.is_new = true;
        }
        report.new_items_count = report.cves.len();
        let text = report.summary("Feed");
        assert!(
            text.contains("CVE-2017-10271 (Oracle WebLogic Server) [exploited]"),
            "{text}"
        );
        assert!(!text.contains("Incidents"));
    }
}
