use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::str::FromStr;

use desec::api::rrsets::MAX_TTL;
use desec::{RecordType, Subname};

use crate::model::{RrsetData, RrsetKey, ZoneState};

const MANAGED_RECORD_TYPES: &[&str] = &[
    "SOA",
    "RRSIG",
    "DNSKEY",
    "CDNSKEY",
    "CDS",
    "NSEC",
    "NSEC3",
    "NSEC3PARAM",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSource {
    Local,
    Remote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    Merge,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedZone {
    pub rrsets: BTreeMap<RrsetKey, RrsetData>,
    pub record_count: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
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

/// Parses an RFC 1035 BIND zonefile into RRsets scoped to `domain`.
pub fn parse_zonefile(input: &str, domain: &str, minimum_ttl: u32) -> Result<ParsedZone, String> {
    let target_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let target_suffix = format!(".{target_domain}");
    let mut origin = format!("{target_domain}.");
    let mut default_ttl: Option<u32> = None;
    let mut last_owner: Option<String> = None;

    let mut rrsets: BTreeMap<RrsetKey, RrsetData> = BTreeMap::new();
    let mut skipped_by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped = 0usize;
    let mut apex_ns_count = 0usize;
    let mut out_of_zone_count = 0usize;
    let mut clamped_min_count = 0usize;
    let mut clamped_max_count = 0usize;
    let mut ttl_mismatch_count = 0usize;

    for (line_no, leading_ws, text) in collect_logical_lines(input)? {
        if !leading_ws && text.starts_with('$') {
            let (directive, rest) = split_first_token(&text);
            let dir_upper = directive.to_ascii_uppercase();
            match dir_upper.as_str() {
                "$ORIGIN" => {
                    let (val, _) = split_first_token(rest);
                    if val.is_empty() {
                        return Err(format!("Line {line_no}: missing $ORIGIN value"));
                    }
                    let resolved = resolve_owner_fqdn(val, &origin);
                    if resolved.is_empty() {
                        return Err(format!("Line {line_no}: invalid $ORIGIN value"));
                    }
                    origin = format!("{resolved}.");
                    last_owner = None;
                }
                "$TTL" => {
                    let (val, _) = split_first_token(rest);
                    if val.is_empty() {
                        return Err(format!("Line {line_no}: missing $TTL value"));
                    }
                    let ttl = parse_bind_ttl(val)
                        .ok_or_else(|| format!("Line {line_no}: invalid $TTL {val}"))?;
                    default_ttl = Some(ttl);
                }
                "$INCLUDE" => {
                    return Err(format!("Line {line_no}: $INCLUDE is not supported"));
                }
                _ => {
                    return Err(format!("Line {line_no}: unsupported directive {directive}"));
                }
            }
            continue;
        }

        let (raw_owner, mut rest) = if leading_ws {
            let prev = last_owner
                .clone()
                .ok_or_else(|| format!("Line {line_no}: missing record name"))?;
            (prev, text.as_str())
        } else {
            let (tok, tail) = split_first_token(&text);
            if tok.is_empty() {
                continue;
            }
            last_owner = Some(tok.to_owned());
            (tok.to_owned(), tail)
        };

        let mut line_ttl: Option<u32> = None;
        let mut saw_class = false;

        let rtype = loop {
            let (tok, tail) = split_first_token(rest);
            if tok.is_empty() {
                return Err(format!("Line {line_no}: missing record type"));
            }
            let upper = tok.to_ascii_uppercase();
            if !saw_class && upper == "IN" {
                saw_class = true;
                rest = tail;
                continue;
            }
            if !saw_class && matches!(upper.as_str(), "CH" | "HS" | "CS" | "ANY") {
                return Err(format!("Line {line_no}: unsupported class {tok}"));
            }
            if line_ttl.is_none()
                && let Some(parsed_ttl) = parse_bind_ttl(tok)
            {
                line_ttl = Some(parsed_ttl);
                rest = tail;
                continue;
            }
            rest = tail;
            break upper;
        };

        let rdata = rest.trim();
        if rdata.is_empty() {
            return Err(format!("Line {line_no}: missing record data"));
        }

        if MANAGED_RECORD_TYPES.contains(&rtype.as_str()) {
            skipped += 1;
            *skipped_by_type.entry(rtype).or_insert(0) += 1;
            continue;
        }

        let fqdn = resolve_owner_fqdn(&raw_owner, &origin);
        let subname = if fqdn == target_domain {
            String::new()
        } else if let Some(prefix) = fqdn.strip_suffix(&target_suffix) {
            prefix.to_owned()
        } else {
            skipped += 1;
            out_of_zone_count += 1;
            continue;
        };

        if subname.is_empty() && rtype == "NS" {
            skipped += 1;
            apex_ns_count += 1;
            continue;
        }

        Subname::new(&subname).map_err(|e| format!("Line {line_no}: {e}"))?;
        RecordType::from_str(&rtype).map_err(|e| format!("Line {line_no}: {e}"))?;

        let mut effective_ttl = line_ttl
            .or(default_ttl)
            .unwrap_or_else(|| minimum_ttl.max(3600));
        if effective_ttl < minimum_ttl {
            effective_ttl = minimum_ttl;
            clamped_min_count += 1;
        } else if effective_ttl > MAX_TTL {
            effective_ttl = MAX_TTL;
            clamped_max_count += 1;
        }

        let key = RrsetKey::new(subname, rtype);
        let entry = rrsets
            .entry(key)
            .or_insert_with(|| RrsetData::new(effective_ttl, Vec::new()));

        if entry.ttl != effective_ttl {
            entry.ttl = entry.ttl.min(effective_ttl);
            ttl_mismatch_count += 1;
        }

        let record = rdata.to_owned();
        if !entry.records.contains(&record) {
            entry.records.push(record);
        }
    }

    let mut warnings = Vec::new();
    for (rtype, count) in skipped_by_type {
        warnings.push(format!("Skipped {rtype}: {count}"));
    }
    if apex_ns_count > 0 {
        warnings.push(format!("Skipped apex NS: {apex_ns_count}"));
    }
    if out_of_zone_count > 0 {
        warnings.push(format!("Skipped out-of-zone: {out_of_zone_count}"));
    }
    if clamped_min_count > 0 {
        warnings.push(format!("TTL raised to {minimum_ttl}s: {clamped_min_count}"));
    }
    if clamped_max_count > 0 {
        warnings.push(format!("TTL capped at {MAX_TTL}s: {clamped_max_count}"));
    }
    if ttl_mismatch_count > 0 {
        warnings.push(format!("Normalized mixed RRset TTL: {ttl_mismatch_count}"));
    }

    let record_count = rrsets.values().map(|d| d.records.len()).sum();

    Ok(ParsedZone {
        rrsets,
        record_count,
        skipped,
        warnings,
    })
}

/// Applies parsed zonefile RRsets to `zone.local` without touching `zone.remote`.
pub fn apply_import(zone: &mut ZoneState, parsed: &ParsedZone, mode: ImportMode) {
    match mode {
        ImportMode::Merge => {
            for (key, data) in &parsed.rrsets {
                zone.local.insert(key.clone(), data.clone());
            }
        }
        ImportMode::Replace => {
            let apex_ns_key = RrsetKey::new("", "NS");
            let preserved_apex_ns = zone.remote.get(&apex_ns_key).cloned();
            zone.local = parsed.rrsets.clone();
            if let Some(ns_data) = preserved_apex_ns {
                zone.local.entry(apex_ns_key).or_insert(ns_data);
            }
        }
    }
}

fn collect_logical_lines(input: &str) -> Result<Vec<(usize, bool, String)>, String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut start_line = 0usize;
    let mut leading_ws = false;
    let mut in_quotes = false;
    let mut paren_depth = 0usize;
    let mut escaped = false;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line_starts_with_ws = raw_line
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_whitespace());

        let mut stripped = String::new();
        for ch in raw_line.chars() {
            if in_quotes {
                stripped.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = false;
                }
                continue;
            }

            match ch {
                ';' => break,
                '"' => {
                    in_quotes = true;
                    stripped.push(ch);
                }
                '(' => {
                    paren_depth += 1;
                    stripped.push(' ');
                }
                ')' => {
                    if paren_depth == 0 {
                        return Err(format!("Line {line_no}: unexpected closing parenthesis"));
                    }
                    paren_depth -= 1;
                    stripped.push(' ');
                }
                _ => stripped.push(ch),
            }
        }

        if in_quotes {
            return Err(format!("Line {line_no}: unclosed quote"));
        }

        let trimmed = stripped.trim();
        if current.is_empty() {
            if trimmed.is_empty() {
                continue;
            }
            start_line = line_no;
            leading_ws = line_starts_with_ws;
            current.push_str(trimmed);
        } else if !trimmed.is_empty() {
            current.push(' ');
            current.push_str(trimmed);
        }

        if paren_depth == 0 && !current.is_empty() {
            lines.push((start_line, leading_ws, std::mem::take(&mut current)));
        }
    }

    if paren_depth > 0 {
        return Err(format!("Line {start_line}: unclosed parenthesis"));
    }

    Ok(lines)
}

fn split_first_token(input: &str) -> (&str, &str) {
    let trimmed = input.trim_start();
    if let Some(pos) = trimmed.find(|c: char| c.is_ascii_whitespace()) {
        (&trimmed[..pos], trimmed[pos..].trim_start())
    } else {
        (trimmed, "")
    }
}

fn resolve_owner_fqdn(raw: &str, origin: &str) -> String {
    let origin_clean = origin.trim_end_matches('.').to_ascii_lowercase();
    let lower = raw.trim().to_ascii_lowercase();

    if lower == "@" {
        return origin_clean;
    }
    if let Some(abs) = lower.strip_suffix('.') {
        return abs.trim_end_matches('.').to_owned();
    }
    if origin_clean.is_empty() {
        lower
    } else {
        format!("{lower}.{origin_clean}")
    }
}

fn parse_bind_ttl(raw: &str) -> Option<u32> {
    if raw.is_empty() {
        return None;
    }
    if raw.chars().all(|c| c.is_ascii_digit()) {
        return raw.parse::<u32>().ok();
    }

    let mut total: u64 = 0;
    let mut current: u64 = 0;
    let mut saw_digit = false;

    for ch in raw.chars() {
        if let Some(d) = ch.to_digit(10) {
            saw_digit = true;
            current = current.checked_mul(10)?.checked_add(u64::from(d))?;
        } else {
            if !saw_digit {
                return None;
            }
            let mult = match ch.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return None,
            };
            total = total.checked_add(current.checked_mul(mult)?)?;
            current = 0;
            saw_digit = false;
        }
    }

    if saw_digit {
        total = total.checked_add(current)?;
    }

    u32::try_from(total).ok()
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

    #[test]
    fn roundtrips_exported_zonefile() {
        let mut remote = BTreeMap::new();
        remote.insert(
            RrsetKey::new("", "A"),
            RrsetData::new(3600, vec!["192.0.2.1".to_owned(), "192.0.2.2".to_owned()]),
        );
        remote.insert(
            RrsetKey::new("", "TXT"),
            RrsetData::new(3600, vec![r#""v=spf1; -all""#.to_owned()]),
        );
        remote.insert(
            RrsetKey::new("mail", "MX"),
            RrsetData::new(7200, vec!["10 mail.example.com.".to_owned()]),
        );
        remote.insert(
            RrsetKey::new("www", "CNAME"),
            RrsetData::new(3600, vec!["example.com.".to_owned()]),
        );

        let zone = ZoneState::from_remote("example.com".to_owned(), 3600, remote.clone());
        let exported = format_zonefile(&zone, ExportSource::Local);
        let parsed = parse_zonefile(&exported, "example.com", 3600).unwrap();

        assert_eq!(parsed.rrsets, remote);
        assert_eq!(parsed.record_count, 5);
        assert_eq!(parsed.skipped, 0);
        assert!(parsed.warnings.is_empty());
    }

    #[test]
    fn parses_multiline_comments_inheritance_origin_and_ttl_units() {
        let input = r#"
$ORIGIN example.com.
$TTL 1h ; default ttl

@ 1d IN SOA ns1.example.com. admin.example.com. (
    2026122701 ; serial
    3600       ; refresh
    600        ; retry
    1209600    ; expire
    3600       ; minimum
)
    IN NS ns1.example.com.
    IN NS ns2.example.com.
    IN A 192.0.2.1
    30m IN TXT "hello; world" ; trailing comment
www IN A 192.0.2.10
other.org. IN A 198.51.100.1
sub 1h30m IN DNSKEY 257 3 13 AwEAAc==
"#;

        let parsed = parse_zonefile(input, "example.com", 3600).unwrap();
        assert_eq!(parsed.rrsets.len(), 3);
        assert_eq!(parsed.record_count, 3);
        assert_eq!(parsed.skipped, 5);

        assert_eq!(
            parsed.rrsets.get(&RrsetKey::new("", "A")).unwrap().ttl,
            3600
        );
        // 30m (1800s) is below minimum_ttl 3600s -> raised to 3600s.
        assert_eq!(
            parsed.rrsets.get(&RrsetKey::new("", "TXT")).unwrap(),
            &RrsetData::new(3600, vec![r#""hello; world""#.to_owned()])
        );
        assert!(parsed.rrsets.contains_key(&RrsetKey::new("www", "A")));
        assert!(
            parsed
                .warnings
                .iter()
                .any(|w| w == "TTL raised to 3600s: 1")
        );
        assert!(parsed.warnings.iter().any(|w| w == "Skipped SOA: 1"));
        assert!(parsed.warnings.iter().any(|w| w == "Skipped apex NS: 2"));
        assert!(parsed.warnings.iter().any(|w| w == "Skipped DNSKEY: 1"));
        assert!(
            parsed
                .warnings
                .iter()
                .any(|w| w == "Skipped out-of-zone: 1")
        );
    }

    #[test]
    fn clamps_max_ttl_normalizes_mixed_rrset_and_rejects_errors() {
        let input = r#"
$ORIGIN example.com.
a 999999 IN A 192.0.2.1
a 7200 IN A 192.0.2.2
"#;
        let parsed = parse_zonefile(input, "example.com", 3600).unwrap();
        let entry = parsed.rrsets.get(&RrsetKey::new("a", "A")).unwrap();
        assert_eq!(entry.ttl, 7200);
        assert_eq!(entry.records.len(), 2);
        assert!(
            parsed
                .warnings
                .iter()
                .any(|w| w == &format!("TTL capped at {MAX_TTL}s: 1"))
        );
        assert!(
            parsed
                .warnings
                .iter()
                .any(|w| w == "Normalized mixed RRset TTL: 1")
        );

        let err = parse_zonefile("$INCLUDE other.zone", "example.com", 3600).unwrap_err();
        assert!(err.contains("Line 1") && err.contains("$INCLUDE"));

        let err = parse_zonefile("@ IN A 192.0.2.1\n@ IN A (", "example.com", 3600).unwrap_err();
        assert!(err.contains("Line 2"));
    }

    #[test]
    fn apply_import_merge_and_replace_preserve_apex_ns() {
        let mut remote = BTreeMap::new();
        remote.insert(
            RrsetKey::new("", "NS"),
            RrsetData::new(3600, vec!["ns1.desec.io.".to_owned()]),
        );
        remote.insert(
            RrsetKey::new("old", "A"),
            RrsetData::new(3600, vec!["192.0.2.5".to_owned()]),
        );

        let parsed = parse_zonefile("new 3600 IN A 192.0.2.9\n", "example.com", 3600).unwrap();

        let mut merged = ZoneState::from_remote("example.com".to_owned(), 3600, remote.clone());
        apply_import(&mut merged, &parsed, ImportMode::Merge);
        assert!(merged.local.contains_key(&RrsetKey::new("old", "A")));
        assert!(merged.local.contains_key(&RrsetKey::new("new", "A")));
        assert!(merged.local.contains_key(&RrsetKey::new("", "NS")));

        let mut replaced = ZoneState::from_remote("example.com".to_owned(), 3600, remote);
        apply_import(&mut replaced, &parsed, ImportMode::Replace);
        assert!(!replaced.local.contains_key(&RrsetKey::new("old", "A")));
        assert!(replaced.local.contains_key(&RrsetKey::new("new", "A")));
        assert!(replaced.local.contains_key(&RrsetKey::new("", "NS")));
    }
}
