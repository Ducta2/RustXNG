//! Opt-in background polling of `[[cti.targets]]`.
//!
//! One task per enabled target: check the page, record its items, and POST
//! the new ones to `cti.webhook_url`. Targets start staggered so a restart
//! does not hit every feed at once, each target waits its own
//! `interval_minutes` (at least five) between checks, and every fetch goes
//! through the shared page reader (robots.txt, public destinations only).
//! The tasks end when the server starts to shut down.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::{Collector, ExtractOptions};
use crate::settings::CtiTarget;

/// Pause between the first checks of consecutive targets.
const STAGGER: Duration = Duration::from_secs(30);

/// Starts one polling task per enabled target.
pub fn spawn(collector: Arc<Collector>, shutdown: watch::Receiver<bool>) -> Vec<JoinHandle<()>> {
    let targets: Vec<CtiTarget> = collector
        .settings()
        .targets
        .iter()
        .filter(|target| target.enabled && !target.url.trim().is_empty())
        .cloned()
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }
    if targets.iter().any(|target| target.render_js) && !collector.can_render() {
        tracing::warn!(
            "cti: some targets set render_js but search.page_renderer_command is empty; they will be read as static HTML"
        );
    }
    tracing::info!("cti: scheduling {} target(s)", targets.len());
    targets
        .into_iter()
        .enumerate()
        .map(|(index, target)| {
            let collector = collector.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(poll(collector, target, STAGGER * index as u32, shutdown))
        })
        .collect()
}

async fn poll(
    collector: Arc<Collector>,
    target: CtiTarget,
    delay: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let interval = Duration::from_secs(
        target
            .interval_minutes
            .max(crate::settings::CTI_MIN_INTERVAL_MINUTES)
            * 60,
    );
    let mut wait = delay;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        check(&collector, &target).await;
        wait = interval;
    }
}

/// One check of a target; failures are logged and retried next interval.
///
/// Items are recorded only once their alert was delivered (or none was
/// due), so a webhook outage delays alerts instead of losing them.
pub async fn check(collector: &Collector, target: &CtiTarget) {
    let options = ExtractOptions {
        render_js: target.render_js,
        force_refresh: true,
        record: false,
    };
    let report = match collector.extract(target.url.trim(), options).await {
        Ok(report) => report,
        Err(error) => {
            tracing::warn!(target = %target.name, "cti: check failed: {error}");
            return;
        }
    };
    tracing::info!(
        target = %target.name,
        new = report.new_items_count,
        total = report.total_items_count,
        "cti: checked"
    );
    for warning in &report.warnings {
        tracing::warn!(target = %target.name, "cti: {warning}");
    }
    let alert = report.new_items_count > 0
        && (!report.first_check || collector.settings().alert_on_first_run);
    if report.new_items_count > 0 && !alert {
        tracing::info!(
            target = %target.name,
            "cti: first check recorded as the baseline; no alert sent"
        );
    }
    if alert && let Err(error) = collector.notify(&report, &target.name).await {
        tracing::warn!(
            target = %target.name,
            "cti: alert not delivered, the items stay new for the next check: {error}"
        );
        return;
    }
    if let Err(error) = collector.commit(&report).await {
        tracing::warn!(target = %target.name, "cti: items not recorded: {error}");
    }
}
