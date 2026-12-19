//! STIX 2.1 bundles for OpenCTI.
//!
//! Every identifier is a UUIDv5 of the item's identity, so sending the same
//! page twice yields the same objects and OpenCTI merges them instead of
//! creating duplicates. Cyber-observable objects (`software`) follow the
//! spec's deterministic-id rule (SCO namespace, canonical JSON of the
//! id-contributing properties).
//!
//! Mapping:
//! - indicator per IOC (`pattern_type: stix`), with OpenCTI's
//!   `x_opencti_main_observable_type` so the observable is created too;
//! - vulnerability per CVE (`external_references` source `cve`), and when a
//!   vendor or product is known, a `software` SCO with a `has` relationship
//!   (OpenCTI's Software → Vulnerability link);
//! - incident per record, `targets` an organization identity and, when the
//!   country maps to ISO 3166-1, a country location;
//! - one report wrapping every object, citing the source page.
//!
//! STIX core leaves incidents nearly empty; `incident_type`, `severity` and
//! `first_seen` follow OpenCTI's incident properties, and remaining details
//! are kept as `x_rustxng_*` custom properties.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::CtiReport;
use super::parser::{Incident, Ioc, IocType};

/// The namespace STIX 2.1 fixes for deterministic SCO identifiers.
const SCO_NAMESPACE: [u8; 16] = [
    0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c, 0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7,
];
/// RustXNG's namespace for the deterministic identifiers of its SDOs.
const RUSTXNG_NAMESPACE: [u8; 16] = [
    0x7c, 0x3d, 0x2a, 0x8e, 0x5b, 0x1f, 0x4e, 0x9a, 0x8c, 0x6d, 0x2f, 0x4b, 0x1a, 0x9e, 0x3c, 0x70,
];
/// Fixed so that the author identity never changes between bundles.
const AUTHOR_CREATED: &str = "2026-01-01T00:00:00.000Z";

/// An RFC 4122 version 5 (SHA-1, name-based) UUID.
pub fn uuid5(namespace: &[u8; 16], name: &str) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(namespace);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = super::parser::hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn sdo_id(kind: &str, name: &str) -> String {
    format!(
        "{kind}--{}",
        uuid5(&RUSTXNG_NAMESPACE, &format!("{kind}|{name}"))
    )
}

/// STIX timestamps carry milliseconds and a `Z`.
pub fn stix_time(rfc3339: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .map(|time| {
            time.with_timezone(&chrono::Utc)
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string()
        })
        .unwrap_or_else(|_| rfc3339.to_string())
}

/// A literal inside a STIX pattern: backslashes and quotes escaped.
fn pattern_literal(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn pattern(ioc: &Ioc) -> (String, &'static str) {
    let value = pattern_literal(&ioc.value);
    match ioc.ioc_type {
        IocType::Sha256 => (format!("[file:hashes.'SHA-256' = '{value}']"), "StixFile"),
        IocType::Sha1 => (format!("[file:hashes.'SHA-1' = '{value}']"), "StixFile"),
        IocType::Md5 => (format!("[file:hashes.MD5 = '{value}']"), "StixFile"),
        IocType::Ipv4 => (format!("[ipv4-addr:value = '{value}']"), "IPv4-Addr"),
        IocType::Ipv6 => (format!("[ipv6-addr:value = '{value}']"), "IPv6-Addr"),
        IocType::Domain => (format!("[domain-name:value = '{value}']"), "Domain-Name"),
        IocType::Url => (format!("[url:value = '{value}']"), "Url"),
    }
}

/// ISO 3166-1 alpha-2 code of a country name or code, when known.
pub fn country_code(country: &str) -> Option<&'static str> {
    let wanted = country.trim().to_lowercase();
    if wanted.len() == 2 {
        return COUNTRIES
            .iter()
            .find(|(code, _)| code.eq_ignore_ascii_case(&wanted))
            .map(|(code, _)| *code);
    }
    COUNTRIES
        .iter()
        .find(|(_, names)| names.split('|').any(|name| name == wanted))
        .map(|(code, _)| *code)
}

/// Codes and lower-case names (alternatives separated by `|`).
const COUNTRIES: &[(&str, &str)] = &[
    ("AE", "united arab emirates|uae"),
    ("AR", "argentina"),
    ("AT", "austria"),
    ("AU", "australia"),
    ("BD", "bangladesh"),
    ("BE", "belgium"),
    ("BG", "bulgaria"),
    ("BR", "brazil"),
    ("CA", "canada"),
    ("CH", "switzerland"),
    ("CL", "chile"),
    ("CN", "china|people's republic of china"),
    ("CO", "colombia"),
    ("CZ", "czech republic|czechia"),
    ("DE", "germany"),
    ("DK", "denmark"),
    ("EE", "estonia"),
    ("EG", "egypt"),
    ("ES", "spain"),
    ("FI", "finland"),
    ("FR", "france"),
    (
        "GB",
        "united kingdom|uk|great britain|england|scotland|wales",
    ),
    ("GR", "greece"),
    ("HK", "hong kong"),
    ("HR", "croatia"),
    ("HU", "hungary"),
    ("ID", "indonesia"),
    ("IE", "ireland"),
    ("IL", "israel"),
    ("IN", "india"),
    ("IR", "iran"),
    ("IT", "italy"),
    ("JP", "japan"),
    ("KE", "kenya"),
    ("KH", "cambodia"),
    ("KP", "north korea|dprk"),
    ("KR", "south korea|korea|republic of korea"),
    ("KZ", "kazakhstan"),
    ("LA", "laos|lao pdr"),
    ("LT", "lithuania"),
    ("LU", "luxembourg"),
    ("LV", "latvia"),
    ("MA", "morocco"),
    ("MM", "myanmar"),
    ("MX", "mexico"),
    ("MY", "malaysia"),
    ("NG", "nigeria"),
    ("NL", "netherlands|the netherlands|holland"),
    ("NO", "norway"),
    ("NZ", "new zealand"),
    ("PE", "peru"),
    ("PH", "philippines|the philippines"),
    ("PK", "pakistan"),
    ("PL", "poland"),
    ("PT", "portugal"),
    ("QA", "qatar"),
    ("RO", "romania"),
    ("RS", "serbia"),
    ("RU", "russia|russian federation"),
    ("SA", "saudi arabia"),
    ("SE", "sweden"),
    ("SG", "singapore"),
    ("SI", "slovenia"),
    ("SK", "slovakia"),
    ("TH", "thailand"),
    ("TR", "turkey|türkiye|turkiye"),
    ("TW", "taiwan"),
    ("UA", "ukraine"),
    (
        "US",
        "united states|usa|united states of america|u.s.|u.s.a.",
    ),
    ("VN", "vietnam|viet nam"),
    ("ZA", "south africa"),
];

/// Collects objects once each, in insertion order.
#[derive(Default)]
struct Objects {
    list: Vec<Value>,
    ids: std::collections::HashSet<String>,
}

impl Objects {
    fn push(&mut self, object: Value) {
        let id = object["id"].as_str().unwrap_or_default().to_string();
        if self.ids.insert(id) {
            self.list.push(object);
        }
    }
}

fn relationship(
    source: &str,
    kind: &str,
    target: &str,
    author: &str,
    now: &str,
    references: &Value,
) -> Value {
    json!({
        "type": "relationship",
        "spec_version": "2.1",
        "id": sdo_id("relationship", &format!("{source}|{kind}|{target}")),
        "created": now,
        "modified": now,
        "relationship_type": kind,
        "source_ref": source,
        "target_ref": target,
        "created_by_ref": author,
        "external_references": references,
    })
}

fn incident_objects(
    incident: &Incident,
    objects: &mut Objects,
    author: &str,
    now: &str,
    references: &Value,
) {
    let incident_id = sdo_id("incident", &incident.fingerprint);
    let name = match &incident.attack_type {
        Some(kind) => format!("{} — {}", incident.victim, kind),
        None => incident.victim.clone(),
    };
    let mut description = Vec::new();
    for (label, value) in [
        ("Victim", Some(&incident.victim)),
        ("Date", incident.date.as_ref()),
        ("Country", incident.country.as_ref()),
        ("Sector", incident.sector.as_ref()),
        ("Type", incident.attack_type.as_ref()),
        ("Scale", incident.scale.as_ref()),
        ("Details", incident.description.as_ref()),
    ] {
        if let Some(value) = value {
            description.push(format!("{label}: {value}"));
        }
    }
    let mut object = json!({
        "type": "incident",
        "spec_version": "2.1",
        "id": incident_id,
        "created": now,
        "modified": now,
        "name": name,
        "description": description.join("\n"),
        "created_by_ref": author,
        "labels": ["rustxng-cti"],
        "external_references": references,
    });
    if let Some(kind) = &incident.attack_type {
        object["incident_type"] = json!(kind.to_lowercase());
    }
    if let Some(severity) = incident.severity {
        object["severity"] = json!(severity.as_str());
    }
    if let Some(date) = &incident.date
        && chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok()
    {
        object["first_seen"] = json!(format!("{date}T00:00:00.000Z"));
    }
    for (key, value) in [
        ("x_rustxng_country", &incident.country),
        ("x_rustxng_sector", &incident.sector),
        ("x_rustxng_scale", &incident.scale),
    ] {
        if let Some(value) = value {
            object[key] = json!(value);
        }
    }
    objects.push(object);

    let victim_id = sdo_id("identity", &incident.victim.to_lowercase());
    let mut victim = json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": victim_id,
        "created": now,
        "modified": now,
        "name": incident.victim,
        "identity_class": "organization",
        "created_by_ref": author,
    });
    if let Some(sector) = &incident.sector {
        let sectors: Vec<String> = sector
            .split([',', '/', ';'])
            .map(|part| part.trim().to_lowercase().replace(' ', "-"))
            .filter(|part| !part.is_empty())
            .collect();
        if !sectors.is_empty() {
            victim["sectors"] = json!(sectors);
        }
    }
    objects.push(victim);
    objects.push(relationship(
        &incident_id,
        "targets",
        &victim_id,
        author,
        now,
        references,
    ));

    if let Some(country) = &incident.country
        && let Some(code) = country_code(country)
    {
        let location_id = sdo_id("location", code);
        objects.push(json!({
            "type": "location",
            "spec_version": "2.1",
            "id": location_id,
            "created": now,
            "modified": now,
            "name": country,
            "country": code,
            "x_opencti_location_type": "Country",
            "created_by_ref": author,
        }));
        objects.push(relationship(
            &incident_id,
            "targets",
            &location_id,
            author,
            now,
            references,
        ));
    }
}

/// The report's items as a STIX 2.1 bundle.
pub fn bundle(report: &CtiReport) -> Value {
    let now = stix_time(&report.timestamp);
    let references = json!([{
        "source_name": report.title.clone().unwrap_or_else(|| "source page".into()),
        "url": report.source_url,
    }]);
    let author = sdo_id("identity", "rustxng-cti-collector");
    let mut objects = Objects::default();
    objects.push(json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": author,
        "created": AUTHOR_CREATED,
        "modified": AUTHOR_CREATED,
        "name": "RustXNG CTI Collector",
        "identity_class": "system",
    }));

    for ioc in &report.iocs {
        let (pattern, observable) = pattern(ioc);
        let mut description = ioc.description.clone();
        if let Some(context) = &ioc.context {
            description.push('\n');
            description.push_str(context);
        }
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": sdo_id("indicator", &pattern),
            "created": now,
            "modified": now,
            "name": ioc.value,
            "description": description,
            "indicator_types": ["unknown"],
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": now,
            "labels": ["rustxng-cti", ioc.ioc_type.as_str()],
            "created_by_ref": author,
            "external_references": references,
            "x_opencti_main_observable_type": observable,
        }));
    }

    for cve in &report.cves {
        let vulnerability_id = sdo_id("vulnerability", &cve.cve_id);
        let mut vulnerability = json!({
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": vulnerability_id,
            "created": now,
            "modified": now,
            "name": cve.cve_id,
            "description": cve.context,
            "created_by_ref": author,
            "external_references": [
                {"source_name": "cve", "external_id": cve.cve_id},
                references[0].clone(),
            ],
        });
        let mut labels = vec!["rustxng-cti"];
        if cve.exploited {
            labels.push("exploited");
        }
        vulnerability["labels"] = json!(labels);
        if let Some(score) = cve.cvss {
            vulnerability["x_opencti_cvss_base_score"] = json!(score);
        }
        if let Some(severity) = cve.severity {
            vulnerability["x_opencti_cvss_base_severity"] = json!(severity.as_str().to_uppercase());
        }
        if let Some(vendor) = &cve.vendor {
            vulnerability["x_rustxng_vendor"] = json!(vendor);
        }
        if let Some(product) = &cve.product {
            vulnerability["x_rustxng_product"] = json!(product);
        }
        objects.push(vulnerability);
        if cve.vendor.is_some() || cve.product.is_some() {
            let name = cve
                .product
                .clone()
                .or_else(|| cve.vendor.clone())
                .unwrap_or_default();
            let mut contributing = BTreeMap::new();
            contributing.insert("name", name.clone());
            if let Some(vendor) = &cve.vendor {
                contributing.insert("vendor", vendor.clone());
            }
            let canonical = serde_json::to_string(&contributing).unwrap_or_default();
            let software_id = format!("software--{}", uuid5(&SCO_NAMESPACE, &canonical));
            let mut software = json!({
                "type": "software",
                "spec_version": "2.1",
                "id": software_id,
                "name": name,
            });
            if let Some(vendor) = &cve.vendor {
                software["vendor"] = json!(vendor);
            }
            objects.push(software);
            objects.push(relationship(
                &software_id,
                "has",
                &vulnerability_id,
                &author,
                &now,
                &references,
            ));
        }
    }

    for incident in &report.incidents {
        incident_objects(incident, &mut objects, &author, &now, &references);
    }

    let refs: Vec<Value> = objects
        .list
        .iter()
        .skip(1)
        .map(|object| object["id"].clone())
        .collect();
    if !refs.is_empty() {
        let name = match &report.title {
            Some(title) => format!("CTI extraction: {title}"),
            None => format!("CTI extraction: {}", report.source_url),
        };
        objects.push(json!({
            "type": "report",
            "spec_version": "2.1",
            "id": sdo_id("report", &format!("{}|{}", report.source_url, report.fingerprint)),
            "created": now,
            "modified": now,
            "name": name,
            "description": format!(
                "{} CVEs, {} indicators and {} incidents extracted from {} ({} new).",
                report.cves.len(), report.iocs.len(), report.incidents.len(),
                report.source_url, report.new_items_count
            ),
            "report_types": ["threat-report"],
            "published": now,
            "object_refs": refs,
            "created_by_ref": author,
            "labels": ["rustxng-cti"],
            "external_references": references,
        }));
    }
    json!({
        "type": "bundle",
        "id": format!("bundle--{}", uuid5(&RUSTXNG_NAMESPACE, &format!("bundle|{}|{}|{}", report.source_url, report.fingerprint, now))),
        "objects": objects.list,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid5_matches_the_rfc_example() {
        // Python: uuid.uuid5(uuid.NAMESPACE_DNS, "python.org")
        let dns = [
            0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4,
            0x30, 0xc8,
        ];
        assert_eq!(
            uuid5(&dns, "python.org"),
            "886313e1-3b8a-5372-9b90-0c9aee199e5d"
        );
    }

    #[test]
    fn patterns_escape_quotes() {
        let ioc = Ioc {
            value: "http://x/'a\\b".into(),
            ioc_type: IocType::Url,
            description: String::new(),
            context: None,
            fingerprint: String::new(),
            is_new: true,
        };
        assert_eq!(pattern(&ioc).0, r"[url:value = 'http://x/\'a\\b']");
    }

    #[test]
    fn countries_map_to_iso_codes() {
        assert_eq!(country_code("Belgium"), Some("BE"));
        assert_eq!(country_code(" viet nam "), Some("VN"));
        assert_eq!(country_code("us"), Some("US"));
        assert_eq!(country_code("Atlantis"), None);
    }

    #[test]
    fn stix_times_have_milliseconds() {
        assert_eq!(
            stix_time("2026-12-19T01:02:03Z"),
            "2026-12-19T01:02:03.000Z"
        );
        assert_eq!(
            stix_time("2026-12-19T08:02:03+07:00"),
            "2026-12-19T01:02:03.000Z"
        );
    }
}
