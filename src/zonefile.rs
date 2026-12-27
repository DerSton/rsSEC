use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::{RrsetData, RrsetKey, ZoneState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSource {
    Local,
    Remote,
}

impl ExportSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Remote => "Cloud",
        }
    }
}

/// Serializes a zone deterministically as an RFC 1035 / RFC 2308 BIND zonefile.
pub fn format_zonefile(zone: &ZoneState, source: ExportSource) -> String {
    let rrsets = match source {
        ExportSource::Local => &zone.local,
        ExportSource::Remote => &zone.remote,
    };
    format_rrsets(&zone.domain, zone.minimum_ttl, rrsets, source)
}

/// Serializes a map of RRsets into a deterministic RFC 1035 / RFC 2308 BIND zonefile.
pub fn format_rrsets(
    domain: &str,
    minimum_ttl: u32,
    rrsets: &BTreeMap<RrsetKey, RrsetData>,
    source: ExportSource,
) -> String {
    let clean_domain = domain.trim().trim_end_matches('.');
    let origin = format!("{clean_domain}.");
    let default_ttl = minimum_ttl.max(3600);

    let mut out = String::new();
    let _ = writeln!(out, "; Zone: {clean_domain}");
    let _ = writeln!(out, "; Source: {}", source.label());
    let _ = writeln!(out, "$ORIGIN {origin}");
    let _ = writeln!(out, "$TTL {default_ttl}");
    out.push('\n');

    if rrsets.is_empty() {
        out.push_str("; No records\n");
        return out;
    }

    let owner_width = rrsets
        .keys()
        .map(|k| k.display_subname().len())
        .max()
        .unwrap_or(1)
        .clamp(1, 24);

    for (key, data) in rrsets {
        let owner = key.display_subname();
        let mut records: Vec<&str> = data.records.iter().map(String::as_str).collect();
        records.sort_unstable();

        for raw in records {
            let record = sanitize_single_line(raw);
            let _ = writeln!(
                out,
                "{owner:<owner_width$}  {:<7}  IN  {:<10}  {record}",
                data.ttl, key.rtype
            );
        }
    }

    if !out.ends_with('\n') {
        out.push('\n');
    }

    out
}

fn sanitize_single_line(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ").trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_origin_and_emits_ttl_header() {
        let zf_no_dot = format_rrsets("example.com", 600, &BTreeMap::new(), ExportSource::Remote);
        assert!(zf_no_dot.contains("; Zone: example.com\n"));
        assert!(zf_no_dot.contains("; Source: Cloud\n"));
        assert!(zf_no_dot.contains("$ORIGIN example.com.\n"));
        assert!(zf_no_dot.contains("$TTL 3600\n"));
        assert!(zf_no_dot.ends_with("; No records\n"));

        let zf_with_dot =
            format_rrsets("example.com..", 7200, &BTreeMap::new(), ExportSource::Local);
        assert!(zf_with_dot.contains("; Zone: example.com\n"));
        assert!(zf_with_dot.contains("; Source: Local\n"));
        assert!(zf_with_dot.contains("$ORIGIN example.com.\n"));
        assert!(zf_with_dot.contains("$TTL 7200\n"));
    }

    #[test]
    fn sorts_apex_first_and_records_deterministically() {
        let mut rrsets = BTreeMap::new();
        rrsets.insert(
            RrsetKey::new("www", "CNAME"),
            RrsetData::new(3600, vec!["example.com.".to_owned()]),
        );
        rrsets.insert(
            RrsetKey::new("", "A"),
            RrsetData::new(3600, vec!["192.0.2.2".to_owned(), "192.0.2.1".to_owned()]),
        );
        rrsets.insert(
            RrsetKey::new("", "TXT"),
            RrsetData::new(3600, vec![r#""v=spf1 -all""#.to_owned()]),
        );
        rrsets.insert(
            RrsetKey::new("", "MX"),
            RrsetData::new(
                7200,
                vec![
                    "20 mail2.example.com.".to_owned(),
                    "10 mail1.example.com.".to_owned(),
                ],
            ),
        );
        rrsets.insert(
            RrsetKey::new("app", "AAAA"),
            RrsetData::new(3600, vec!["2001:db8::1".to_owned()]),
        );
        rrsets.insert(
            RrsetKey::new("", "CAA"),
            RrsetData::new(3600, vec![r#"0 issue "letsencrypt.org""#.to_owned()]),
        );
        rrsets.insert(
            RrsetKey::new("_sip._udp", "SRV"),
            RrsetData::new(3600, vec!["10 5 5060 sip.example.com.".to_owned()]),
        );

        let out = format_rrsets("example.com", 3600, &rrsets, ExportSource::Local);
        let record_lines: Vec<&str> = out
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with(';') && !l.starts_with('$'))
            .collect();

        // Apex '@' comes first, sorted by type: A, CAA, MX, TXT; then _sip._udp, app, www.
        assert!(record_lines[0].starts_with("@") && record_lines[0].contains("192.0.2.1"));
        assert!(record_lines[1].starts_with("@") && record_lines[1].contains("192.0.2.2"));
        assert!(record_lines[2].starts_with("@") && record_lines[2].contains("CAA"));
        assert!(record_lines[3].starts_with("@") && record_lines[3].contains("10 mail1.example.com."));
        assert!(record_lines[4].starts_with("@") && record_lines[4].contains("20 mail2.example.com."));
        assert!(record_lines[5].starts_with("@") && record_lines[5].contains(r#""v=spf1 -all""#));
        assert!(record_lines[6].starts_with("_sip._udp") && record_lines[6].contains("SRV"));
        assert!(record_lines[7].starts_with("app") && record_lines[7].contains("AAAA"));
        assert!(record_lines[8].starts_with("www") && record_lines[8].contains("CNAME"));
    }

    #[test]
    fn distinguishes_local_and_remote_sources() {
        let mut remote = BTreeMap::new();
        remote.insert(
            RrsetKey::new("", "A"),
            RrsetData::new(3600, vec!["192.0.2.1".to_owned()]),
        );

        let mut zone = ZoneState::from_remote("example.com".to_owned(), 3600, remote);
        zone.upsert_local(
            None,
            RrsetKey::new("staging", "A"),
            RrsetData::new(3600, vec!["192.0.2.99".to_owned()]),
        )
        .unwrap();

        let local_out = format_zonefile(&zone, ExportSource::Local);
        let remote_out = format_zonefile(&zone, ExportSource::Remote);

        assert!(local_out.contains("staging"));
        assert!(local_out.contains("192.0.2.99"));
        assert!(!remote_out.contains("staging"));
        assert!(!remote_out.contains("192.0.2.99"));
    }

    #[test]
    fn sanitizes_newlines_in_rdata() {
        let mut rrsets = BTreeMap::new();
        rrsets.insert(
            RrsetKey::new("", "TXT"),
            RrsetData::new(3600, vec!["\"line1\r\nline2\"".to_owned()]),
        );

        let out = format_rrsets("example.com", 3600, &rrsets, ExportSource::Local);
        let record_lines: Vec<&str> = out
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with(';') && !l.starts_with('$'))
            .collect();
        assert_eq!(record_lines.len(), 1);
        assert!(record_lines[0].contains("\"line1  line2\""));
    }
}
