//! Threat-intelligence extraction from one page's markup.
//!
//! Everything here is pure: markup in, [`Extraction`] out. The coordinator in
//! [`super`] fetches the page and compares the items with the store.
//!
//! Sources, in order of trust:
//! 1. HTML tables: a row keeps its cells, so an indicator found in a row is
//!    described by the row's other cells, and a row whose headers name a
//!    victim becomes an incident.
//! 2. JSON embedded in `<script>` (Next.js/Nuxt data, JSON-LD): JavaScript
//!    trackers often ship their records there even without rendering.
//! 3. Visible text and a few attributes (`href`, `title`, `data-*`): free
//!    indicators and CVEs, with the surrounding sentence as context.
//!
//! Vendor, product and severity are best-effort: a column or a reported
//! value wins, a heuristic fills the gap and says so (`severity_source`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;
use scraper::{Html, node::Node};
use serde::{Deserialize, Serialize};

/// Most items of one kind kept from a page; further ones set `truncated`.
pub const MAX_IOCS: usize = 5000;
pub const MAX_CVES: usize = 1000;
pub const MAX_INCIDENTS: usize = 2000;
/// Longest context or description kept per item, in characters.
const MAX_CONTEXT_CHARS: usize = 280;
/// JSON values visited at most per page, so hostile data stays cheap.
const MAX_JSON_NODES: usize = 200_000;
const MAX_JSON_DEPTH: usize = 16;

/// Elements whose text is never visible.
/// `title` is read separately; `head` itself is walked for its scripts.
const HIDDEN: &[&str] = &["script", "style", "template", "noscript", "svg", "title"];
/// Elements that end a line of text.
const BLOCKS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "br",
    "dd",
    "details",
    "div",
    "dl",
    "dt",
    "figcaption",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "summary",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "ul",
];

/// Domains that appear on most pages and are never indicators.
const BENIGN_DOMAINS: &[&str] = &[
    "example.com",
    "example.net",
    "example.org",
    "localhost",
    "ogp.me",
    "purl.org",
    "schema.org",
    "w3.org",
    "www.w3.org",
    "xmlns.com",
];

/// Suffixes that make a dotted word a file name rather than a domain.
const FILE_EXTENSIONS: &[&str] = &[
    "asp", "aspx", "bak", "bat", "bin", "cfg", "cgi", "conf", "cpp", "cs", "css", "csv", "dat",
    "db", "dll", "doc", "docm", "docx", "elf", "exe", "gif", "gz", "htm", "html", "ico", "ini",
    "iso", "jar", "java", "jpeg", "jpg", "js", "json", "jsp", "jsx", "lnk", "log", "lua", "md",
    "msi", "mjs", "php", "pl", "png", "ps1", "py", "rar", "rb", "rs", "scr", "sh", "so", "sql",
    "svg", "sys", "tar", "tmp", "toml", "ts", "tsx", "txt", "vbs", "webp", "woff", "woff2", "xls",
    "xlsm", "xlsx", "xml", "yaml", "yml",
];

/// Vendors recognised in free text, longest names first so that
/// "Palo Alto Networks" wins over a shorter overlap.
const VENDORS: &[&str] = &[
    "Palo Alto Networks",
    "Schneider Electric",
    "Rockwell Automation",
    "Trend Micro",
    "Check Point",
    "Red Hat",
    "SonicWall",
    "SolarWinds",
    "ConnectWise",
    "Progress",
    "Microsoft",
    "Atlassian",
    "Fortinet",
    "Broadcom",
    "Synology",
    "Qualcomm",
    "Mozilla",
    "Samsung",
    "Siemens",
    "Juniper",
    "Ivanti",
    "Citrix",
    "Apache",
    "VMware",
    "Oracle",
    "Google",
    "Adobe",
    "Apple",
    "Cisco",
    "Zyxel",
    "D-Link",
    "TP-Link",
    "Netgear",
    "QNAP",
    "Sophos",
    "Veeam",
    "Zimbra",
    "Jenkins",
    "GitLab",
    "GitHub",
    "WordPress",
    "Drupal",
    "Huawei",
    "Lenovo",
    "Kaseya",
    "Linux",
    "Android",
    "Chrome",
    "SAP",
    "IBM",
    "Dell",
    "HPE",
    "F5",
];

/// Words that end a product name read after a vendor's.
const PRODUCT_STOP_WORDS: &[&str] = &[
    "and", "are", "before", "by", "could", "for", "from", "has", "have", "in", "is", "may", "of",
    "on", "or", "prior", "that", "the", "through", "to", "versions", "via", "was", "were", "which",
    "with",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IocType {
    Sha256,
    Sha1,
    Md5,
    Ipv4,
    Ipv6,
    Domain,
    Url,
}

impl IocType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Domain => "domain",
            Self::Url => "url",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256 hash",
            Self::Sha1 => "SHA-1 hash",
            Self::Md5 => "MD5 hash",
            Self::Ipv4 => "IPv4 address",
            Self::Ipv6 => "IPv6 address",
            Self::Domain => "Domain",
            Self::Url => "URL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    fn from_cvss(score: f32) -> Self {
        match score {
            score if score >= 9.0 => Self::Critical,
            score if score >= 7.0 => Self::High,
            score if score >= 4.0 => Self::Medium,
            _ => Self::Low,
        }
    }

    /// A reported value: a word, or a 0–10 score.
    fn parse(value: &str) -> Option<Self> {
        let value = value.trim().to_ascii_lowercase();
        if let Ok(score) = value.parse::<f32>() {
            return (0.0..=10.0)
                .contains(&score)
                .then(|| Self::from_cvss(score));
        }
        let word = value.split(|c: char| !c.is_ascii_alphabetic()).next()?;
        match word {
            "critical" | "severe" | "catastrophic" => Some(Self::Critical),
            "high" | "important" | "major" => Some(Self::High),
            "medium" | "moderate" | "elevated" => Some(Self::Medium),
            "low" | "minor" | "informational" | "info" => Some(Self::Low),
            _ => None,
        }
    }
}

/// Where a severity came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeveritySource {
    /// A column or field on the page.
    Reported,
    /// A CVSS score read near the CVE.
    Cvss,
    /// Inferred from scale and attack type.
    Heuristic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ioc {
    pub value: String,
    #[serde(rename = "type")]
    pub ioc_type: IocType,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub fingerprint: String,
    pub is_new: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cve {
    pub cve_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// The page says the flaw is exploited (in the wild, KEV, zero-day).
    pub exploited: bool,
    pub context: String,
    pub fingerprint: String,
    pub is_new: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    /// `YYYY-MM-DD` when the page's date could be read, else as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    pub victim: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sector: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub attack_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity_source: Option<SeveritySource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub fingerprint: String,
    pub is_new: bool,
}

/// What one page yielded.
#[derive(Debug, Clone, Default)]
pub struct Extraction {
    pub title: Option<String>,
    pub cves: Vec<Cve>,
    pub iocs: Vec<Ioc>,
    pub incidents: Vec<Incident>,
    /// Some items were dropped at the per-kind limits.
    pub truncated: bool,
    pub tables: usize,
    pub warnings: Vec<String>,
}

/// Extraction choices that do not come from the page.
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    /// Extra domains (and their subdomains) never reported as indicators.
    pub ignore_domains: Vec<String>,
}

/// The stable identity of an item: what the store remembers.
pub fn item_fingerprint(kind: &str, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{kind}|{key}").as_bytes());
    hex(&digest)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn incident_key(victim: &str, date: Option<&str>, attack_type: Option<&str>) -> String {
    let norm = |value: &str| {
        value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    format!(
        "{}|{}|{}",
        norm(victim),
        date.map(norm).unwrap_or_default(),
        attack_type.map(norm).unwrap_or_default()
    )
}

static VENDOR: LazyLock<Regex> = LazyLock::new(|| {
    let names: Vec<String> = VENDORS.iter().map(|vendor| regex::escape(vendor)).collect();
    Regex::new(&format!(r"\b(?:{})\b", names.join("|"))).unwrap()
});
static CVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").unwrap());
static SHA256: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap());
static SHA1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[a-fA-F0-9]{40}\b").unwrap());
static MD5: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[a-fA-F0-9]{32}\b").unwrap());
static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
    )
    .unwrap()
});
static IPV6: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:|::)(?:[0-9a-f]{0,4}:){1,7}[0-9a-f]{0,4}\b").unwrap()
});
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bhttps?://[^\s"'<>`]+"#).unwrap());
static DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b").unwrap()
});
static CVSS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bCVSS(?:\s*v?[234](?:\.\d)?)?(?:\s+base)?(?:\s+score)?\s*(?:of|:|=)?\s*(\d{1,2}(?:\.\d)?)\b")
        .unwrap()
});
static EXPLOITED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:actively exploited|exploited in the wild|in-the-wild exploitation|under active exploitation|known exploited|KEV|zero-day|0-day)\b")
        .unwrap()
});
static RECORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\d[\d,.\s]*\d|\d)\s*(k|thousand|m|mn|million|b|bn|billion)?\b").unwrap()
});
/// Defanging forms undone before scanning: `hxxp`, `[.]`, `(.)`, `[dot]`, `[:]`.
static DEFANGED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]|\[://\]|\bhxxp(s?)\b|\bfxp\b")
        .unwrap()
});

/// Undo common defanging so `evil[.]com` and `hxxp://` are found.
pub fn refang(text: &str) -> String {
    DEFANGED
        .replace_all(text, |captures: &regex::Captures| {
            let matched = captures[0].to_ascii_lowercase();
            match matched.as_str() {
                "[:]" => ":".to_string(),
                "[://]" => "://".to_string(),
                "fxp" => "ftp".to_string(),
                _ if matched.starts_with("hxxp") => {
                    format!("http{}", captures.get(1).map_or("", |m| m.as_str()))
                }
                _ => ".".to_string(),
            }
        })
        .into_owned()
}

/// A table with its header row, if it has one.
#[derive(Debug, Default, Clone)]
struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

/// The parts of a page the extractors read.
#[derive(Debug, Default)]
struct PageParts {
    title: Option<String>,
    /// Visible text, one block per line.
    lines: Vec<String>,
    tables: Vec<Table>,
    /// `href`, `title`, `data-*` values, scanned for hashes only.
    attributes: Vec<String>,
    /// Bodies of JSON `<script>` elements.
    json: Vec<String>,
}

fn collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// One pass over the document: visible lines, tables, attributes and JSON.
fn collect(document: &Html) -> PageParts {
    enum Step<N> {
        Enter(N),
        Leave(&'static str),
    }
    let mut parts = PageParts::default();
    let mut line = String::new();
    // Open tables, innermost last; each holds the row being built.
    let mut tables: Vec<(Table, Option<Vec<String>>, bool)> = Vec::new();
    // Text of the cell being read, innermost last.
    let mut cells: Vec<String> = Vec::new();
    let mut stack = vec![Step::Enter(document.tree.root())];
    while let Some(step) = stack.pop() {
        let node = match step {
            Step::Enter(node) => node,
            Step::Leave(name) => {
                match name {
                    "td" | "th" => {
                        let text = collapse(&cells.pop().unwrap_or_default());
                        if let Some((_, Some(row), header)) = tables.last_mut() {
                            row.push(text);
                            if name == "td" {
                                *header = false;
                            }
                        }
                    }
                    "tr" => {
                        if let Some((table, row, header)) = tables.last_mut()
                            && let Some(row) = row.take()
                            && row.iter().any(|cell| !cell.is_empty())
                        {
                            if *header && table.headers.is_empty() && table.rows.is_empty() {
                                table.headers = row;
                            } else {
                                table.rows.push(row);
                            }
                        }
                    }
                    "table" => {
                        if let Some((table, _, _)) = tables.pop() {
                            parts.tables.push(table);
                        }
                    }
                    _ => {}
                }
                if BLOCKS.contains(&name) {
                    flush(&mut line, &mut parts.lines);
                }
                continue;
            }
        };
        match node.value() {
            Node::Text(text) => {
                line.push_str(text);
                if let Some(cell) = cells.last_mut() {
                    cell.push_str(text);
                    cell.push(' ');
                }
            }
            Node::Element(element) => {
                let name = element.name();
                for (attribute, value) in element.attrs() {
                    if matches!(attribute, "href" | "title" | "value" | "content")
                        || attribute.starts_with("data-")
                    {
                        if value.len() >= 32 {
                            parts.attributes.push(value.to_string());
                        }
                    }
                }
                if name == "title" && parts.title.is_none() {
                    let title: String = node
                        .children()
                        .filter_map(|child| child.value().as_text().map(|t| t.to_string()))
                        .collect();
                    let title = collapse(&title);
                    if !title.is_empty() {
                        parts.title = Some(title);
                    }
                }
                if name == "script" {
                    let kind = element
                        .attr("type")
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let id = element.attr("id").unwrap_or_default();
                    if kind.contains("json") || id == "__NEXT_DATA__" || id == "__NUXT_DATA__" {
                        let body: String = node
                            .children()
                            .filter_map(|child| child.value().as_text().map(|t| t.to_string()))
                            .collect();
                        parts.json.push(body);
                    }
                }
                if HIDDEN.contains(&name) {
                    continue;
                }
                let name: &'static str = match name {
                    "table" => {
                        tables.push((Table::default(), None, false));
                        "table"
                    }
                    "tr" => {
                        if let Some((_, row, header)) = tables.last_mut() {
                            *row = Some(Vec::new());
                            *header = true;
                        }
                        "tr"
                    }
                    "td" => {
                        cells.push(String::new());
                        "td"
                    }
                    "th" => {
                        cells.push(String::new());
                        "th"
                    }
                    other => BLOCKS
                        .iter()
                        .find(|block| **block == other)
                        .copied()
                        .unwrap_or(""),
                };
                if BLOCKS.contains(&name) {
                    flush(&mut line, &mut parts.lines);
                }
                stack.push(Step::Leave(name));
                stack.extend(node.children().rev().map(Step::Enter));
            }
            Node::Document | Node::Fragment => {
                stack.extend(node.children().rev().map(Step::Enter));
            }
            _ => {}
        }
    }
    flush(&mut line, &mut parts.lines);
    while let Some((table, _, _)) = tables.pop() {
        parts.tables.push(table);
    }
    parts
}

fn flush(line: &mut String, lines: &mut Vec<String>) {
    let text = collapse(line);
    if !text.is_empty() {
        lines.push(text);
    }
    line.clear();
}

/// Incident fields a table header or JSON key can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Field {
    Victim,
    Country,
    Sector,
    AttackType,
    Date,
    Scale,
    Severity,
    Description,
    Vendor,
    Product,
}

fn field_for(header: &str) -> Option<Field> {
    let header = header.trim().to_lowercase().replace(['_', '-'], " ");
    let has = |words: &[&str]| {
        words
            .iter()
            .any(|word| header.split(' ').any(|h| h == *word))
    };
    if header.is_empty() {
        return None;
    }
    if has(&["vendor", "manufacturer"]) {
        return Some(Field::Vendor);
    }
    if has(&["product", "software"]) {
        return Some(Field::Product);
    }
    if has(&["severity", "criticality", "priority", "risk"]) {
        return Some(Field::Severity);
    }
    if has(&[
        "victim",
        "victims",
        "organization",
        "organisation",
        "company",
        "entity",
        "target",
        "targeted",
    ]) || header == "name"
    {
        return Some(Field::Victim);
    }
    if has(&[
        "country",
        "countries",
        "nation",
        "location",
        "region",
        "geography",
    ]) {
        return Some(Field::Country);
    }
    if has(&["sector", "sectors", "industry", "vertical"]) {
        return Some(Field::Sector);
    }
    if has(&[
        "type",
        "attack",
        "category",
        "vector",
        "method",
        "technique",
    ]) {
        return Some(Field::AttackType);
    }
    if has(&[
        "date",
        "when",
        "reported",
        "disclosed",
        "published",
        "discovered",
        "occurred",
        "day",
    ]) {
        return Some(Field::Date);
    }
    if has(&[
        "scale",
        "impact",
        "records",
        "affected",
        "size",
        "volume",
        "magnitude",
    ]) {
        return Some(Field::Scale);
    }
    if has(&["description", "summary", "details", "notes", "title"]) {
        return Some(Field::Description);
    }
    None
}

/// `YYYY-MM-DD` for the date formats trackers use; others are kept as written.
pub fn normalize_date(value: &str) -> String {
    use chrono::NaiveDate;
    let value = collapse(value);
    let trimmed = value.trim_end_matches(['.', ',']);
    // ISO timestamps: keep the date part.
    if let Some(date) = trimmed.get(..10)
        && let Ok(date) = NaiveDate::parse_from_str(date, "%Y-%m-%d")
    {
        return date.format("%Y-%m-%d").to_string();
    }
    let cleaned = trimmed
        .replace("1st", "1")
        .replace("2nd", "2")
        .replace("3rd", "3")
        .replace("th,", ",")
        .replace("th ", " ");
    for format in [
        "%Y/%m/%d",
        "%d %B %Y",
        "%d %b %Y",
        "%B %d, %Y",
        "%b %d, %Y",
        "%B %d %Y",
        "%b %d %Y",
        "%d.%m.%Y",
        "%Y.%m.%d",
    ] {
        if let Ok(date) = NaiveDate::parse_from_str(&cleaned, format) {
            return date.format("%Y-%m-%d").to_string();
        }
    }
    trimmed.to_string()
}

/// Number of records or people a scale text mentions, if any.
fn scale_count(scale: &str) -> Option<f64> {
    RECORDS
        .captures_iter(scale)
        .filter_map(|captures| {
            let digits: String = captures[1]
                .chars()
                .filter(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            // "600,000" and "1.2 million": a dot followed by three digits is
            // a thousands separator, otherwise a decimal point.
            let number = if captures.get(2).is_none() {
                digits.replace('.', "").parse::<f64>().ok()?
            } else {
                digits.parse::<f64>().ok()?
            };
            let multiplier = match captures
                .get(2)
                .map(|m| m.as_str().to_ascii_lowercase())
                .as_deref()
            {
                Some("k" | "thousand") => 1e3,
                Some("m" | "mn" | "million") => 1e6,
                Some("b" | "bn" | "billion") => 1e9,
                _ => 1.0,
            };
            Some(number * multiplier)
        })
        .reduce(f64::max)
}

/// A severity from the incident's scale and type when the page names none.
fn incident_severity(scale: Option<&str>, attack_type: Option<&str>) -> Option<Severity> {
    let by_scale = scale.and_then(scale_count).map(|count| match count {
        count if count >= 1_000_000.0 => Severity::Critical,
        count if count >= 100_000.0 => Severity::High,
        count if count >= 10_000.0 => Severity::Medium,
        _ => Severity::Low,
    });
    let kind = attack_type.unwrap_or_default().to_lowercase();
    let by_type = if [
        "ransomware",
        "wiper",
        "destructive",
        "supply chain",
        "supply-chain",
    ]
    .iter()
    .any(|word| kind.contains(word))
    {
        Some(Severity::High)
    } else if ["breach", "leak", "intrusion", "espionage", "compromise"]
        .iter()
        .any(|word| kind.contains(word))
    {
        Some(Severity::Medium)
    } else if ["ddos", "denial of service", "defacement"]
        .iter()
        .any(|word| kind.contains(word))
    {
        Some(Severity::Low)
    } else {
        None
    };
    by_scale.max(by_type)
}

/// Accumulates items without repeats, in page order.
struct Collector<'a> {
    ignore: Vec<String>,
    iocs: Vec<Ioc>,
    ioc_seen: HashSet<(IocType, String)>,
    cves: Vec<Cve>,
    cve_index: HashMap<String, usize>,
    incidents: Vec<Incident>,
    incident_seen: HashSet<String>,
    truncated: bool,
    source_label: &'a str,
}

impl<'a> Collector<'a> {
    fn new(page_url: &url::Url, options: &ParseOptions, source_label: &'a str) -> Self {
        let page_host = page_url
            .host_str()
            .unwrap_or_default()
            .trim_start_matches("www.")
            .to_ascii_lowercase();
        let mut ignore: Vec<String> = BENIGN_DOMAINS.iter().map(|d| d.to_string()).collect();
        ignore.extend(
            options
                .ignore_domains
                .iter()
                .map(|domain| domain.trim().trim_start_matches("*.").to_ascii_lowercase())
                .filter(|domain| !domain.is_empty()),
        );
        if !page_host.is_empty() {
            ignore.push(page_host.clone());
        }
        Self {
            ignore,
            iocs: Vec::new(),
            ioc_seen: HashSet::new(),
            cves: Vec::new(),
            cve_index: HashMap::new(),
            incidents: Vec::new(),
            incident_seen: HashSet::new(),
            truncated: false,
            source_label,
        }
    }

    fn ignored_domain(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.ignore
            .iter()
            .any(|ignored| domain == *ignored || domain.ends_with(&format!(".{ignored}")))
    }

    fn add_ioc(&mut self, ioc_type: IocType, value: String, context: Option<&str>) {
        if !self.ioc_seen.insert((ioc_type, value.clone())) {
            return;
        }
        if self.iocs.len() >= MAX_IOCS {
            self.truncated = true;
            return;
        }
        let description = format!("{} extracted from {}", ioc_type.label(), self.source_label);
        self.iocs.push(Ioc {
            fingerprint: item_fingerprint(&format!("ioc:{}", ioc_type.as_str()), &value),
            value,
            ioc_type,
            description,
            context: context
                .map(|context| clip(&collapse(context), MAX_CONTEXT_CHARS))
                .filter(|context| !context.is_empty()),
            is_new: false,
        });
    }

    /// Every indicator in `text`; `context` describes where it was found.
    fn scan_iocs(&mut self, text: &str, context: Option<&str>) {
        let text = refang(text);
        let context = context.unwrap_or(&text);
        for (regex, ioc_type) in [
            (&*SHA256, IocType::Sha256),
            (&*SHA1, IocType::Sha1),
            (&*MD5, IocType::Md5),
        ] {
            for found in regex.find_iter(&text) {
                let value = found.as_str().to_ascii_lowercase();
                if plausible_hash(&value) {
                    self.add_ioc(ioc_type, value, Some(context));
                }
            }
        }
        for found in IPV4.find_iter(&text) {
            let before = text[..found.start()].chars().next_back();
            let after = text[found.end()..].chars().next();
            let after_next = text[found.end()..].chars().nth(1);
            // Part of a longer dotted number (a version, an OID).
            if before == Some('.')
                || before.is_some_and(|c| c.is_ascii_digit())
                || (after == Some('.') && after_next.is_some_and(|c| c.is_ascii_digit()))
            {
                continue;
            }
            if let Ok(address) = found.as_str().parse::<Ipv4Addr>()
                && crate::fetch::is_global(IpAddr::V4(address))
            {
                self.add_ioc(IocType::Ipv4, address.to_string(), Some(context));
            }
        }
        for found in IPV6.find_iter(&text) {
            if let Ok(address) = found.as_str().parse::<Ipv6Addr>()
                && crate::fetch::is_global(IpAddr::V6(address))
            {
                self.add_ioc(IocType::Ipv6, address.to_string(), Some(context));
            }
        }
        for found in URL.find_iter(&text) {
            let value = found
                .as_str()
                .trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}', '\'', '"']);
            let Ok(parsed) = url::Url::parse(value) else {
                continue;
            };
            let Some(host) = parsed.host_str() else {
                continue;
            };
            if self.ignored_domain(host) {
                continue;
            }
            self.add_ioc(IocType::Url, value.to_string(), Some(context));
        }
        for found in DOMAIN.find_iter(&text) {
            let original = found.as_str();
            // Product names such as "ASP.NET" or "Node.JS": written domains
            // are lowercase, and defanged ones were lowercased by refang.
            if original.chars().any(|c| c.is_ascii_uppercase()) {
                continue;
            }
            let before = text[..found.start()].chars().next_back();
            // The tail of an e-mail address is still a domain; a URL's host
            // (already reported as the URL), a path segment or a dotted
            // identifier is not.
            if matches!(before, Some('/' | '.' | '_' | '\\')) {
                continue;
            }
            let domain = original.to_ascii_lowercase();
            let tld = domain.rsplit('.').next().unwrap_or_default();
            if FILE_EXTENSIONS.contains(&tld) || self.ignored_domain(&domain) {
                continue;
            }
            self.add_ioc(IocType::Domain, domain, Some(context));
        }
    }

    fn add_cve(&mut self, id: &str, context: &str, vendor: Option<&str>, product: Option<&str>) {
        let cve_id = id.to_ascii_uppercase();
        let context = clip(&collapse(context), MAX_CONTEXT_CHARS);
        let (guessed_vendor, guessed_product) = if vendor.is_none() {
            guess_vendor_product(&context, &cve_id)
        } else {
            (None, None)
        };
        let vendor = vendor
            .map(str::to_string)
            .filter(|vendor| !vendor.is_empty())
            .or(guessed_vendor);
        let product = product
            .map(str::to_string)
            .filter(|product| !product.is_empty())
            .or(guessed_product);
        let cvss = CVSS
            .captures(&context)
            .and_then(|captures| captures[1].parse::<f32>().ok())
            .filter(|score| (0.0..=10.0).contains(score));
        let exploited = EXPLOITED.is_match(&context);
        if let Some(&index) = self.cve_index.get(&cve_id) {
            // A later mention can fill what the first one lacked.
            let existing = &mut self.cves[index];
            if existing.vendor.is_none() {
                existing.vendor = vendor;
            }
            if existing.product.is_none() {
                existing.product = product;
            }
            if existing.cvss.is_none() && cvss.is_some() {
                existing.cvss = cvss;
                existing.severity = cvss.map(Severity::from_cvss);
            }
            existing.exploited |= exploited;
            return;
        }
        if self.cves.len() >= MAX_CVES {
            self.truncated = true;
            return;
        }
        self.cve_index.insert(cve_id.clone(), self.cves.len());
        self.cves.push(Cve {
            fingerprint: item_fingerprint("cve", &cve_id),
            cve_id,
            vendor,
            product,
            severity: cvss.map(Severity::from_cvss),
            cvss,
            exploited,
            context,
            is_new: false,
        });
    }

    fn scan_cves(&mut self, text: &str) {
        for found in CVE.find_iter(text) {
            let context = window(text, found.start(), found.end(), MAX_CONTEXT_CHARS);
            self.add_cve(found.as_str(), &context, None, None);
        }
    }

    fn add_incident(&mut self, fields: &HashMap<Field, String>) {
        let get = |field| {
            fields
                .get(&field)
                .map(|value| collapse(value))
                .filter(|value| !value.is_empty() && value != "-" && value != "N/A")
        };
        let Some(victim) = get(Field::Victim) else {
            return;
        };
        // A header row repeated inside the body.
        if field_for(&victim) == Some(Field::Victim) {
            return;
        }
        let date = get(Field::Date).map(|date| normalize_date(&date));
        let attack_type = get(Field::AttackType);
        let scale = get(Field::Scale);
        let key = incident_key(&victim, date.as_deref(), attack_type.as_deref());
        if !self.incident_seen.insert(key.clone()) {
            return;
        }
        if self.incidents.len() >= MAX_INCIDENTS {
            self.truncated = true;
            return;
        }
        let (severity, severity_source) =
            match get(Field::Severity).and_then(|value| Severity::parse(&value)) {
                Some(severity) => (Some(severity), Some(SeveritySource::Reported)),
                None => match incident_severity(scale.as_deref(), attack_type.as_deref()) {
                    Some(severity) => (Some(severity), Some(SeveritySource::Heuristic)),
                    None => (None, None),
                },
            };
        self.incidents.push(Incident {
            fingerprint: item_fingerprint("incident", &key),
            date,
            victim: clip(&victim, MAX_CONTEXT_CHARS),
            country: get(Field::Country),
            sector: get(Field::Sector),
            attack_type,
            scale,
            severity,
            severity_source,
            description: get(Field::Description).map(|d| clip(&d, MAX_CONTEXT_CHARS)),
            is_new: false,
        });
    }

    fn scan_table(&mut self, table: &Table) {
        let fields: Vec<Option<Field>> = table.headers.iter().map(|h| field_for(h)).collect();
        let incident_table = fields.contains(&Some(Field::Victim))
            && fields
                .iter()
                .flatten()
                .filter(|f| **f != Field::Victim)
                .count()
                >= 1;
        for row in &table.rows {
            let row_text = row.join(" | ");
            let mut values: HashMap<Field, String> = HashMap::new();
            for (cell, field) in row.iter().zip(&fields) {
                if let Some(field) = field {
                    values.entry(*field).or_insert_with(|| cell.clone());
                }
            }
            for (index, cell) in row.iter().enumerate() {
                // Each indicator is described by the rest of its row.
                let others: Vec<String> = row
                    .iter()
                    .enumerate()
                    .filter(|(other, value)| *other != index && !value.is_empty())
                    .map(|(other, value)| match table.headers.get(other) {
                        Some(header) if !header.is_empty() => format!("{header}: {value}"),
                        _ => value.clone(),
                    })
                    .collect();
                self.scan_iocs(cell, Some(&others.join(" | ")));
                for found in CVE.find_iter(cell) {
                    self.add_cve(
                        found.as_str(),
                        &row_text,
                        values.get(&Field::Vendor).map(String::as_str),
                        values.get(&Field::Product).map(String::as_str),
                    );
                }
            }
            if incident_table {
                self.add_incident(&values);
            }
        }
    }

    fn scan_json(&mut self, body: &str) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(body.trim()) else {
            return;
        };
        let mut budget = MAX_JSON_NODES;
        let mut stack = vec![(&value, 0usize)];
        while let Some((value, depth)) = stack.pop() {
            if budget == 0 || depth > MAX_JSON_DEPTH {
                break;
            }
            budget -= 1;
            match value {
                serde_json::Value::Array(items) => {
                    for item in items {
                        if let serde_json::Value::Object(object) = item {
                            let mut fields = HashMap::new();
                            for (key, value) in object {
                                if let Some(field) = field_for(key)
                                    && let Some(text) = json_text(value)
                                {
                                    fields.entry(field).or_insert(text);
                                }
                            }
                            if fields.contains_key(&Field::Victim) && fields.len() >= 2 {
                                self.add_incident(&fields);
                            }
                        }
                        stack.push((item, depth + 1));
                    }
                }
                serde_json::Value::Object(object) => {
                    stack.extend(object.values().map(|value| (value, depth + 1)));
                }
                serde_json::Value::String(text) if text.len() < 4096 => {
                    self.scan_cves(text);
                }
                _ => {}
            }
        }
    }
}

fn json_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items
                .iter()
                .filter_map(|item| match item {
                    serde_json::Value::String(text) => Some(text.clone()),
                    serde_json::Value::Object(object) => object
                        .get("name")
                        .and_then(|name| name.as_str())
                        .map(str::to_string),
                    _ => None,
                })
                .collect();
            (!parts.is_empty()).then(|| parts.join(", "))
        }
        serde_json::Value::Object(object) => object
            .get("name")
            .or_else(|| object.get("title"))
            .and_then(|name| name.as_str())
            .map(str::to_string),
        _ => None,
    }
}

fn plausible_hash(value: &str) -> bool {
    let first = value.chars().next().unwrap_or('0');
    !value.chars().all(|c| c == first)
        && !value.chars().all(|c| c.is_ascii_digit())
        && value.chars().any(|c| c.is_ascii_digit())
}

/// About `max` characters of `text` centred on the byte range.
fn window(text: &str, start: usize, end: usize, max: usize) -> String {
    let side = max / 2;
    let before: String = {
        let chars: Vec<char> = text[..start].chars().rev().take(side).collect();
        chars.into_iter().rev().collect()
    };
    let after: String = text[end..].chars().take(side).collect();
    format!("{before}{}{after}", &text[start..end])
}

/// A vendor named near the CVE, and the capitalised words after it.
fn guess_vendor_product(context: &str, cve_id: &str) -> (Option<String>, Option<String>) {
    let position = context.to_ascii_uppercase().find(cve_id).unwrap_or(0);
    let mut best: Option<(usize, &str, usize)> = None;
    for found in VENDOR.find_iter(context) {
        let distance = found.start().abs_diff(position);
        if best.is_none_or(|(_, _, best_distance)| distance < best_distance) {
            best = Some((found.end(), found.as_str(), distance));
        }
    }
    let Some((end, vendor, _)) = best else {
        return (None, None);
    };
    let words: Vec<&str> = context[end..]
        .split_whitespace()
        .take_while(|word| {
            let bare = word.trim_end_matches([',', '.', ';', ':', ')', '(', '\'', '"']);
            !bare.is_empty()
                && !PRODUCT_STOP_WORDS.contains(&bare.to_ascii_lowercase().as_str())
                && !CVE.is_match(bare)
                && (bare
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_uppercase() || c.is_ascii_digit())
                    || bare.contains('.'))
        })
        .take(4)
        .collect();
    // Stop at the word that ended with punctuation.
    let mut product = Vec::new();
    for word in words {
        let bare = word.trim_end_matches([',', '.', ';', ':', ')', '\'', '"']);
        product.push(bare);
        if bare.len() != word.len() {
            break;
        }
    }
    let product = product.join(" ");
    (
        Some(vendor.to_string()),
        (!product.is_empty()).then_some(product),
    )
}

/// Extract the CVEs, indicators and incidents of one page.
pub fn extract(html: &str, page_url: &url::Url, options: &ParseOptions) -> Extraction {
    let document = match crate::content::parse_html(html) {
        Ok(document) => document,
        Err(error) => {
            return Extraction {
                warnings: vec![format!("the page could not be parsed: {error}")],
                ..Extraction::default()
            };
        }
    };
    let parts = collect(&document);
    let label = match &parts.title {
        Some(title) => format!(
            "{} ({})",
            clip(title, 80),
            page_url.host_str().unwrap_or("")
        ),
        None => page_url.host_str().unwrap_or("the page").to_string(),
    };
    let mut collector = Collector::new(page_url, options, &label);
    for table in &parts.tables {
        collector.scan_table(table);
    }
    for body in &parts.json {
        collector.scan_json(body);
    }
    for line in &parts.lines {
        collector.scan_cves(line);
        collector.scan_iocs(line, None);
    }
    for value in &parts.attributes {
        // Hashes only: links are navigation, not indicators.
        for (regex, ioc_type) in [
            (&*SHA256, IocType::Sha256),
            (&*SHA1, IocType::Sha1),
            (&*MD5, IocType::Md5),
        ] {
            for found in regex.find_iter(value) {
                let hash = found.as_str().to_ascii_lowercase();
                if plausible_hash(&hash) {
                    collector.add_ioc(ioc_type, hash, None);
                }
            }
        }
    }
    let mut warnings = Vec::new();
    if parts.lines.is_empty() {
        warnings.push(
            "the page has no visible text; it may need render_js=true or a configured page renderer"
                .to_string(),
        );
    }
    if collector.truncated {
        warnings.push("some items were dropped at the per-page limits".to_string());
    }
    Extraction {
        title: parts.title,
        cves: collector.cves,
        iocs: collector.iocs,
        incidents: collector.incidents,
        truncated: collector.truncated,
        tables: parts.tables.len(),
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(body: &str) -> Extraction {
        let url = url::Url::parse("https://intel.example.net/feed/").unwrap();
        extract(
            &format!("<html><head><title>Feed</title></head><body>{body}</body></html>"),
            &url,
            &ParseOptions::default(),
        )
    }

    fn values(extraction: &Extraction, ioc_type: IocType) -> Vec<String> {
        extraction
            .iocs
            .iter()
            .filter(|ioc| ioc.ioc_type == ioc_type)
            .map(|ioc| ioc.value.clone())
            .collect()
    }

    #[test]
    fn hashes_are_typed_by_length_and_lowercased() {
        let sha256 = "000F85D150AF662ADA1C4E92B7E6F0A1C2D3E4F5A6B7C8D9E0F1A2B3C4D5E6F7";
        let sha1 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";
        let md5 = "5d41402abc4b2a76b9719d911017c592";
        let found = page(&format!("<p>{sha256} {sha1} {md5}</p>"));
        assert_eq!(
            values(&found, IocType::Sha256),
            [sha256.to_ascii_lowercase()]
        );
        assert_eq!(values(&found, IocType::Sha1), [sha1]);
        assert_eq!(values(&found, IocType::Md5), [md5]);
    }

    #[test]
    fn a_sha512_is_not_read_as_two_sha256() {
        let sha512 = "ab".repeat(32) + &"cd".repeat(32);
        let found = page(&format!("<p>{sha512}1</p>"));
        assert!(found.iocs.is_empty(), "{:?}", found.iocs);
    }

    #[test]
    fn repeated_or_decimal_strings_are_not_hashes() {
        let found = page(&format!(
            "<p>{} {}</p>",
            "0".repeat(64),
            "1234567890".repeat(4)
        ));
        assert!(found.iocs.is_empty(), "{:?}", found.iocs);
    }

    #[test]
    fn hashes_in_attributes_are_found() {
        let sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let found = page(&format!(
            r#"<a href="/sample/{sha256}" title="{sha256}">9f86d0818…</a>"#
        ));
        assert_eq!(values(&found, IocType::Sha256), [sha256]);
    }

    #[test]
    fn defanged_indicators_are_refanged() {
        let found = page("<p>C2 at hxxps://evil-c2[.]xyz/gate.php and 45[.]33[.]32[.]156</p>");
        assert_eq!(
            values(&found, IocType::Url),
            ["https://evil-c2.xyz/gate.php"]
        );
        assert_eq!(values(&found, IocType::Ipv4), ["45.33.32.156"]);
    }

    #[test]
    fn private_addresses_and_version_numbers_are_skipped() {
        let found =
            page("<p>10.0.0.1 192.168.1.1 version 1.2.3.4.5 build 10.0.19041.1 and 8.8.8.8</p>");
        assert_eq!(values(&found, IocType::Ipv4), ["8.8.8.8"]);
    }

    #[test]
    fn global_ipv6_addresses_are_found_but_times_are_not() {
        let found = page("<p>beacon to 2a03:2880:f10c:83:face:b00c:0:25de at 12:30:45 and ::1</p>");
        assert_eq!(
            values(&found, IocType::Ipv6),
            ["2a03:2880:f10c:83:face:b00c:0:25de"]
        );
    }

    #[test]
    fn domains_skip_files_products_and_the_page_host() {
        let found = page(
            "<p>payload.exe from update-check.ru via loader.js; ASP.NET; see intel.example.net and schema.org</p>",
        );
        assert_eq!(values(&found, IocType::Domain), ["update-check.ru"]);
    }

    #[test]
    fn configured_domains_are_ignored_with_their_subdomains() {
        let url = url::Url::parse("https://feed.example.net/").unwrap();
        let options = ParseOptions {
            ignore_domains: vec!["microsoft.com".into()],
        };
        let found = extract(
            "<p>see learn.microsoft.com and bad-domain.top</p>",
            &url,
            &options,
        );
        assert_eq!(values(&found, IocType::Domain), ["bad-domain.top"]);
    }

    #[test]
    fn cves_get_vendor_product_cvss_and_exploitation() {
        let found = page(
            "<p>Oracle WebLogic Server is affected by CVE-2017-10271 (CVSS 7.5), actively exploited by miners.</p>\
             <p>Another mention of cve-2017-10271.</p>",
        );
        assert_eq!(found.cves.len(), 1);
        let cve = &found.cves[0];
        assert_eq!(cve.cve_id, "CVE-2017-10271");
        assert_eq!(cve.vendor.as_deref(), Some("Oracle"));
        assert_eq!(cve.product.as_deref(), Some("WebLogic Server"));
        assert_eq!(cve.cvss, Some(7.5));
        assert_eq!(cve.severity, Some(Severity::High));
        assert!(cve.exploited);
    }

    #[test]
    fn cve_vendor_and_product_columns_win() {
        let found = page(
            "<table><tr><th>CVE</th><th>Vendor</th><th>Product</th></tr>\
             <tr><td>CVE-2024-3400</td><td>Palo Alto Networks</td><td>PAN-OS GlobalProtect</td></tr></table>",
        );
        assert_eq!(found.cves[0].vendor.as_deref(), Some("Palo Alto Networks"));
        assert_eq!(
            found.cves[0].product.as_deref(),
            Some("PAN-OS GlobalProtect")
        );
    }

    #[test]
    fn incident_tables_become_incidents() {
        let found = page(
            "<table><thead><tr><th>Date</th><th>Victim</th><th>Country</th><th>Sector</th><th>Attack Type</th><th>Scale</th></tr></thead>\
             <tbody><tr><td>December 18, 2026</td><td>Federal Public Service Finance</td><td>Belgium</td><td>Government</td><td>Data breach</td><td>approx. 600,000 records</td></tr>\
             <tr><td>2026-12-17</td><td>Acme Hospital</td><td>France</td><td>Healthcare</td><td>Ransomware</td><td>-</td></tr></tbody></table>",
        );
        assert_eq!(found.incidents.len(), 2);
        let first = &found.incidents[0];
        assert_eq!(first.date.as_deref(), Some("2026-12-18"));
        assert_eq!(first.victim, "Federal Public Service Finance");
        assert_eq!(first.country.as_deref(), Some("Belgium"));
        assert_eq!(first.attack_type.as_deref(), Some("Data breach"));
        assert_eq!(first.scale.as_deref(), Some("approx. 600,000 records"));
        assert_eq!(first.severity, Some(Severity::High));
        assert_eq!(first.severity_source, Some(SeveritySource::Heuristic));
        assert_eq!(found.incidents[1].severity, Some(Severity::High));
        assert_eq!(found.incidents[1].scale, None);
    }

    #[test]
    fn a_reported_severity_is_kept() {
        let found = page(
            "<table><tr><th>Organization</th><th>Severity</th></tr><tr><td>Org A</td><td>Critical</td></tr></table>",
        );
        assert_eq!(found.incidents[0].severity, Some(Severity::Critical));
        assert_eq!(
            found.incidents[0].severity_source,
            Some(SeveritySource::Reported)
        );
    }

    #[test]
    fn tables_without_victims_are_not_incidents_but_describe_iocs() {
        let sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let found = page(&format!(
            "<table><tr><th>SHA256</th><th>Family</th><th>First seen</th></tr>\
             <tr><td>{sha256}</td><td>LummaStealer</td><td>2026-12-18</td></tr></table>"
        ));
        assert!(found.incidents.is_empty());
        assert_eq!(
            found.iocs[0].context.as_deref(),
            Some("Family: LummaStealer | First seen: 2026-12-18")
        );
    }

    #[test]
    fn embedded_json_records_become_incidents() {
        let found = page(
            r#"<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"incidents":[
                {"date":"2026-12-18","victim":"Federal Public Service Finance","country":"Belgium","attack_type":"data breach","records_affected":"600000"},
                {"date":"2026-12-16","victim":{"name":"City of X"},"country":"US","type":"ransomware"}
            ]}}}</script><div id="root"></div>"#,
        );
        assert_eq!(found.incidents.len(), 2, "{:?}", found.incidents);
        assert_eq!(found.incidents[0].scale.as_deref(), Some("600000"));
        assert_eq!(found.incidents[1].victim, "City of X");
    }

    #[test]
    fn an_empty_shell_warns_about_rendering() {
        let found = page(r#"<div id="root"></div><script src="/app.js"></script>"#);
        assert!(found.warnings.iter().any(|w| w.contains("render_js")));
    }

    #[test]
    fn dates_are_normalised() {
        assert_eq!(normalize_date("2026-12-18T10:00:00Z"), "2026-12-18");
        assert_eq!(normalize_date("18 December 2026"), "2026-12-18");
        assert_eq!(normalize_date("Dec 18, 2026"), "2026-12-18");
        assert_eq!(normalize_date("December 18th, 2026"), "2026-12-18");
        assert_eq!(normalize_date("Q4 2026"), "Q4 2026");
    }

    #[test]
    fn fingerprints_are_stable_and_kind_scoped() {
        assert_eq!(
            item_fingerprint("cve", "CVE-1"),
            item_fingerprint("cve", "CVE-1")
        );
        assert_ne!(
            item_fingerprint("cve", "x"),
            item_fingerprint("ioc:domain", "x")
        );
    }

    #[test]
    fn scale_counts_read_separators_and_words() {
        assert_eq!(scale_count("approx. 600,000 records"), Some(600_000.0));
        assert_eq!(scale_count("1.2 million customers"), Some(1_200_000.0));
        assert_eq!(scale_count("3.5M users"), Some(3_500_000.0));
        assert_eq!(scale_count("unknown"), None);
    }
}
