use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use desec::api::rrsets::MAX_TTL;
use desec::{RecordType, Subname};

pub const RECORD_TYPES: &[&str] = &[
    "A",
    "AAAA",
    "AFSDB",
    "APL",
    "CAA",
    "CDNSKEY",
    "CDS",
    "CERT",
    "CNAME",
    "DHCID",
    "DLV",
    "DNAME",
    "DNSKEY",
    "DS",
    "EUI48",
    "EUI64",
    "HINFO",
    "HTTPS",
    "KX",
    "L32",
    "L64",
    "LOC",
    "LP",
    "MX",
    "NAPTR",
    "NID",
    "NS",
    "OPENPGPKEY",
    "PTR",
    "RP",
    "SMIMEA",
    "SPF",
    "SRV",
    "SSHFP",
    "SVCB",
    "TLSA",
    "TXT",
    "URI",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    pub unix_secs: i64,
    pub formatted: String,
}

impl Timestamp {
    pub fn now_unix_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn relative(&self, now_secs: i64) -> String {
        let delta = now_secs.saturating_sub(self.unix_secs).max(0);
        if delta < 60 {
            "just now".to_owned()
        } else if delta < 3600 {
            format!("{}m ago", delta / 60)
        } else if delta < 86_400 {
            format!("{}h ago", delta / 3600)
        } else if delta < 86_400 * 30 {
            format!("{}d ago", delta / 86_400)
        } else if delta < 86_400 * 365 {
            format!("{}mo ago", delta / (86_400 * 30))
        } else {
            format!("{}y ago", delta / (86_400 * 365))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RrsetMeta {
    pub name: String,
    pub created: Timestamp,
    pub touched: Option<Timestamp>,
}

impl RrsetMeta {
    pub fn last_activity(&self) -> &Timestamp {
        self.touched.as_ref().unwrap_or(&self.created)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZoneSort {
    #[default]
    Name,
    Touched,
    Created,
    Type,
}

impl ZoneSort {
    pub const ALL: [Self; 4] = [Self::Name, Self::Touched, Self::Created, Self::Type];

    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Touched => "Touched",
            Self::Created => "Created",
            Self::Type => "Type",
        }
    }
}

pub fn sort_rows(rows: &mut [ZoneRow], sort: ZoneSort) {
    match sort {
        ZoneSort::Name => rows.sort_by(|a, b| a.key.cmp(&b.key)),
        ZoneSort::Touched => rows.sort_by(|a, b| {
            let ta = a.meta.as_ref().map(|m| m.last_activity().unix_secs);
            let tb = b.meta.as_ref().map(|m| m.last_activity().unix_secs);
            match (tb, ta) {
                (Some(b_ts), Some(a_ts)) => b_ts.cmp(&a_ts).then_with(|| a.key.cmp(&b.key)),
                (Some(_), None) => Ordering::Greater,
                (None, Some(_)) => Ordering::Less,
                (None, None) => a.key.cmp(&b.key),
            }
        }),
        ZoneSort::Created => rows.sort_by(|a, b| {
            let ca = a.meta.as_ref().map(|m| m.created.unix_secs);
            let cb = b.meta.as_ref().map(|m| m.created.unix_secs);
            match (cb, ca) {
                (Some(b_ts), Some(a_ts)) => b_ts.cmp(&a_ts).then_with(|| a.key.cmp(&b.key)),
                (Some(_), None) => Ordering::Greater,
                (None, Some(_)) => Ordering::Less,
                (None, None) => a.key.cmp(&b.key),
            }
        }),
        ZoneSort::Type => rows.sort_by(|a, b| {
            a.key
                .rtype
                .cmp(&b.key.rtype)
                .then_with(|| a.key.cmp(&b.key))
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainKeyInfo {
    pub dnskey: String,
    pub ds: Vec<String>,
    pub managed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainDetails {
    pub name: String,
    pub minimum_ttl: u32,
    pub created: Timestamp,
    pub published: Option<Timestamp>,
    pub touched: Option<Timestamp>,
    pub keys: Vec<DomainKeyInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMeta {
    pub created: Timestamp,
    pub limit_domains: Option<u32>,
    pub domains_under_management: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSummary {
    pub name: String,
    pub minimum_ttl: u32,
    pub created: Option<Timestamp>,
    pub published: Option<Timestamp>,
    pub touched: Option<Timestamp>,
}

/// Unique identity of an RRset within a zone: `(subname, type)`.
/// `subname` uses the deSEC API payload format (`""` for the zone apex).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RrsetKey {
    pub subname: String,
    pub rtype: String,
}

impl RrsetKey {
    pub fn new(subname: impl Into<String>, rtype: impl Into<String>) -> Self {
        let raw_sub = subname.into();
        let trimmed_sub = raw_sub.trim();
        let normalized_sub = if trimmed_sub.is_empty() || trimmed_sub == "@" {
            String::new()
        } else {
            trimmed_sub.to_ascii_lowercase()
        };
        let normalized_type = rtype.into().trim().to_ascii_uppercase();

        Self {
            subname: normalized_sub,
            rtype: normalized_type,
        }
    }

    pub fn display_subname(&self) -> &str {
        if self.subname.is_empty() {
            "@"
        } else {
            &self.subname
        }
    }
}

impl Ord for RrsetKey {
    fn cmp(&self, other: &Self) -> Ordering {
        // Place the zone apex (`""`) first, then sort alphabetically by subname and type.
        match (self.subname.is_empty(), other.subname.is_empty()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => self
                .subname
                .cmp(&other.subname)
                .then_with(|| self.rtype.cmp(&other.rtype)),
        }
    }
}

impl PartialOrd for RrsetKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Eq)]
pub struct RrsetData {
    pub ttl: u32,
    pub records: Vec<String>,
}

impl RrsetData {
    pub fn new(ttl: u32, records: Vec<String>) -> Self {
        Self { ttl, records }
    }

    fn sorted_records(&self) -> Vec<&str> {
        let mut sorted: Vec<&str> = self.records.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        sorted
    }
}

impl PartialEq for RrsetData {
    fn eq(&self, other: &Self) -> bool {
        self.ttl == other.ttl && self.sorted_records() == other.sorted_records()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowStatus {
    Synced,
    Added,
    Modified,
    Deleted,
}

impl RowStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Synced => "Synced",
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Deleted => "Deleted",
        }
    }

    pub fn is_changed(self) -> bool {
        self != Self::Synced
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueDiffKind {
    Unchanged,
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordValueDiff {
    pub kind: ValueDiffKind,
    pub value: String,
}

/// A single RRset card in the zone view, holding both cloud (`remote`) and working (`local`) snapshots.
#[derive(Debug, Clone)]
pub struct ZoneRow {
    pub key: RrsetKey,
    pub status: RowStatus,
    pub remote: Option<RrsetData>,
    pub local: Option<RrsetData>,
    pub meta: Option<RrsetMeta>,
}

impl ZoneRow {
    /// Returns the data used to pre-populate the editor when clicking `Edit`.
    /// For a row marked `Deleted`, editing starts from its cloud data and restores it on save.
    pub fn editable_data(&self) -> &RrsetData {
        self.local
            .as_ref()
            .or(self.remote.as_ref())
            .expect("ZoneRow always has local or remote data")
    }

    /// Compares individual record values between cloud (`remote`) and working (`local`) state.
    pub fn record_diffs(&self) -> Vec<RecordValueDiff> {
        diff_records(self.remote.as_ref(), self.local.as_ref())
    }

    pub fn matches_filter(&self, query_lower: &str, type_filter: &str, changes_only: bool) -> bool {
        if changes_only && !self.status.is_changed() {
            return false;
        }
        if type_filter != "All" && self.key.rtype != type_filter {
            return false;
        }
        if query_lower.is_empty() {
            return true;
        }

        let sub_match = self
            .key
            .display_subname()
            .to_ascii_lowercase()
            .contains(query_lower);
        let type_match = self.key.rtype.to_ascii_lowercase().contains(query_lower);
        let val_match = self
            .remote
            .iter()
            .chain(self.local.iter())
            .flat_map(|d| d.records.iter())
            .any(|v| v.to_ascii_lowercase().contains(query_lower));

        sub_match || type_match || val_match
    }
}

/// Computes an order-insensitive diff of individual record values between cloud and local state.
pub fn diff_records(remote: Option<&RrsetData>, local: Option<&RrsetData>) -> Vec<RecordValueDiff> {
    match (remote, local) {
        (None, Some(loc)) => loc
            .records
            .iter()
            .map(|v| RecordValueDiff {
                kind: ValueDiffKind::Added,
                value: v.clone(),
            })
            .collect(),

        (Some(rem), None) => rem
            .records
            .iter()
            .map(|v| RecordValueDiff {
                kind: ValueDiffKind::Removed,
                value: v.clone(),
            })
            .collect(),

        (Some(rem), Some(loc)) => {
            let rem_set: BTreeSet<&str> = rem.records.iter().map(String::as_str).collect();
            let loc_set: BTreeSet<&str> = loc.records.iter().map(String::as_str).collect();
            let mut diffs = Vec::new();

            for r in &rem.records {
                if !loc_set.contains(r.as_str()) {
                    diffs.push(RecordValueDiff {
                        kind: ValueDiffKind::Removed,
                        value: r.clone(),
                    });
                }
            }
            for l in &loc.records {
                let kind = if rem_set.contains(l.as_str()) {
                    ValueDiffKind::Unchanged
                } else {
                    ValueDiffKind::Added
                };
                diffs.push(RecordValueDiff {
                    kind,
                    value: l.clone(),
                });
            }
            diffs
        }

        (None, None) => Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOp {
    Create {
        key: RrsetKey,
        data: RrsetData,
    },
    Update {
        key: RrsetKey,
        old: RrsetData,
        new: RrsetData,
    },
    Delete {
        key: RrsetKey,
        old: RrsetData,
    },
}

impl DiffOp {
    pub fn key(&self) -> &RrsetKey {
        match self {
            Self::Create { key, .. } | Self::Update { key, .. } | Self::Delete { key, .. } => key,
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Create { .. } => "ADD",
            Self::Update { .. } => "MODIFY",
            Self::Delete { .. } => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffSummary {
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
}

impl DiffSummary {
    pub fn total(self) -> usize {
        self.added + self.modified + self.deleted
    }

    pub fn is_empty(self) -> bool {
        self.total() == 0
    }
}

/// Holds both the authoritative deSEC (`remote`) state and the user's `local` working state.
#[derive(Debug, Clone)]
pub struct ZoneState {
    pub domain: String,
    pub minimum_ttl: u32,
    pub remote: BTreeMap<RrsetKey, RrsetData>,
    pub local: BTreeMap<RrsetKey, RrsetData>,
    pub meta: BTreeMap<RrsetKey, RrsetMeta>,
}

impl ZoneState {
    #[cfg(test)]
    pub fn from_remote(
        domain: String,
        minimum_ttl: u32,
        rrsets: BTreeMap<RrsetKey, RrsetData>,
    ) -> Self {
        Self::from_remote_with_meta(domain, minimum_ttl, rrsets, BTreeMap::new())
    }

    pub fn from_remote_with_meta(
        domain: String,
        minimum_ttl: u32,
        rrsets: BTreeMap<RrsetKey, RrsetData>,
        meta: BTreeMap<RrsetKey, RrsetMeta>,
    ) -> Self {
        Self {
            domain,
            minimum_ttl,
            local: rrsets.clone(),
            remote: rrsets,
            meta,
        }
    }

    fn all_keys(&self) -> BTreeSet<RrsetKey> {
        let mut keys = BTreeSet::new();
        keys.extend(self.remote.keys().cloned());
        keys.extend(self.local.keys().cloned());
        keys
    }

    pub fn rows(&self) -> Vec<ZoneRow> {
        self.all_keys()
            .into_iter()
            .filter_map(|key| {
                let meta = self.meta.get(&key).cloned();
                match (self.remote.get(&key), self.local.get(&key)) {
                    (Some(rem), Some(loc)) => {
                        let status = if rem == loc {
                            RowStatus::Synced
                        } else {
                            RowStatus::Modified
                        };
                        Some(ZoneRow {
                            key,
                            status,
                            remote: Some(rem.clone()),
                            local: Some(loc.clone()),
                            meta,
                        })
                    }
                    (None, Some(loc)) => Some(ZoneRow {
                        key,
                        status: RowStatus::Added,
                        remote: None,
                        local: Some(loc.clone()),
                        meta,
                    }),
                    (Some(rem), None) => Some(ZoneRow {
                        key,
                        status: RowStatus::Deleted,
                        remote: Some(rem.clone()),
                        local: None,
                        meta,
                    }),
                    (None, None) => None,
                }
            })
            .collect()
    }

    pub fn diff(&self) -> Vec<DiffOp> {
        let mut ops = Vec::new();
        for key in self.all_keys() {
            match (self.remote.get(&key), self.local.get(&key)) {
                (None, Some(new)) => ops.push(DiffOp::Create {
                    key,
                    data: new.clone(),
                }),
                (Some(old), Some(new)) if old != new => ops.push(DiffOp::Update {
                    key,
                    old: old.clone(),
                    new: new.clone(),
                }),
                (Some(old), None) => ops.push(DiffOp::Delete {
                    key,
                    old: old.clone(),
                }),
                _ => {}
            }
        }
        ops
    }

    pub fn summary(&self) -> DiffSummary {
        let mut summary = DiffSummary::default();
        for (key, rem) in &self.remote {
            match self.local.get(key) {
                Some(loc) if loc != rem => summary.modified += 1,
                None => summary.deleted += 1,
                _ => {}
            }
        }
        for key in self.local.keys() {
            if !self.remote.contains_key(key) {
                summary.added += 1;
            }
        }
        summary
    }

    pub fn is_dirty(&self) -> bool {
        !self.summary().is_empty()
    }

    pub fn upsert_local(
        &mut self,
        original_key: Option<&RrsetKey>,
        new_key: RrsetKey,
        data: RrsetData,
    ) -> Result<(), String> {
        Subname::new(&new_key.subname).map_err(|err| format!("{err}"))?;
        RecordType::from_str(&new_key.rtype).map_err(|err| format!("{err}"))?;

        if data.records.is_empty() {
            return Err("At least one record value is required.".to_owned());
        }
        if data.ttl < self.minimum_ttl {
            return Err(format!(
                "TTL must be at least {} seconds (domain minimum).",
                self.minimum_ttl
            ));
        }
        if data.ttl > MAX_TTL {
            return Err(format!("TTL cannot exceed {MAX_TTL} seconds."));
        }

        let is_rename = original_key.is_some_and(|old| old != &new_key);
        let is_new = original_key.is_none();

        if (is_new || is_rename) && self.local.contains_key(&new_key) {
            return Err(format!(
                "An RRset for {} {} already exists locally.",
                new_key.display_subname(),
                new_key.rtype
            ));
        }

        if let Some(old) = original_key
            && old != &new_key
        {
            self.local.remove(old);
        }

        self.local.insert(new_key, data);
        Ok(())
    }

    pub fn delete_local(&mut self, key: &RrsetKey) {
        self.local.remove(key);
    }

    pub fn delete_bulk_local<'a>(&mut self, keys: impl IntoIterator<Item = &'a RrsetKey>) {
        for key in keys {
            self.local.remove(key);
        }
    }

    pub fn set_ttl_bulk<'a>(
        &mut self,
        keys: impl IntoIterator<Item = &'a RrsetKey>,
        ttl: u32,
    ) -> Result<usize, String> {
        if ttl < self.minimum_ttl {
            return Err(format!(
                "TTL must be at least {}s (domain minimum).",
                self.minimum_ttl
            ));
        }
        if ttl > MAX_TTL {
            return Err(format!("TTL cannot exceed {MAX_TTL}s."));
        }

        let mut updated = 0;
        for key in keys {
            if let Some(loc) = self.local.get_mut(key) {
                loc.ttl = ttl;
                updated += 1;
            } else if let Some(rem) = self.remote.get(key) {
                let mut restored = rem.clone();
                restored.ttl = ttl;
                self.local.insert(key.clone(), restored);
                updated += 1;
            }
        }
        Ok(updated)
    }

    pub fn revert_key(&mut self, key: &RrsetKey) {
        if let Some(rem) = self.remote.get(key) {
            self.local.insert(key.clone(), rem.clone());
        } else {
            self.local.remove(key);
        }
    }

    pub fn revert_bulk<'a>(&mut self, keys: impl IntoIterator<Item = &'a RrsetKey>) {
        for key in keys {
            self.revert_key(key);
        }
    }

    pub fn discard_all(&mut self) {
        self.local = self.remote.clone();
    }

    pub fn available_record_types(&self) -> Vec<String> {
        let mut types: BTreeSet<String> = RECORD_TYPES.iter().map(|s| (*s).to_owned()).collect();
        for key in self.remote.keys().chain(self.local.keys()) {
            types.insert(key.rtype.clone());
        }
        types.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_matches_diff_and_diff_records_is_order_insensitive() {
        let mut remote = BTreeMap::new();
        remote.insert(
            RrsetKey::new("", "A"),
            RrsetData::new(3600, vec!["192.0.2.1".to_owned(), "192.0.2.2".to_owned()]),
        );
        remote.insert(
            RrsetKey::new("old", "A"),
            RrsetData::new(3600, vec!["192.0.2.9".to_owned()]),
        );
        remote.insert(
            RrsetKey::new("www", "CNAME"),
            RrsetData::new(3600, vec!["example.com.".to_owned()]),
        );

        let mut zone = ZoneState::from_remote("example.com".to_owned(), 3600, remote);
        // Reordered A records -> still synced.
        zone.upsert_local(
            Some(&RrsetKey::new("", "A")),
            RrsetKey::new("", "A"),
            RrsetData::new(3600, vec!["192.0.2.2".to_owned(), "192.0.2.1".to_owned()]),
        )
        .unwrap();
        assert!(!zone.is_dirty());

        // Add one, modify one, delete one.
        zone.upsert_local(
            None,
            RrsetKey::new("new", "AAAA"),
            RrsetData::new(3600, vec!["2001:db8::1".to_owned()]),
        )
        .unwrap();
        zone.upsert_local(
            Some(&RrsetKey::new("www", "CNAME")),
            RrsetKey::new("www", "CNAME"),
            RrsetData::new(7200, vec!["cdn.example.com.".to_owned()]),
        )
        .unwrap();
        zone.delete_local(&RrsetKey::new("old", "A"));

        assert_eq!(
            zone.summary(),
            DiffSummary {
                added: 1,
                modified: 1,
                deleted: 1,
            }
        );
        assert_eq!(zone.diff().len(), 3);

        let diffs = diff_records(
            zone.remote.get(&RrsetKey::new("", "A")),
            zone.local.get(&RrsetKey::new("", "A")),
        );
        assert!(diffs.iter().all(|d| d.kind == ValueDiffKind::Unchanged));
    }

    #[test]
    fn upsert_and_bulk_ttl_reject_invalid_subname_and_excessive_ttl() {
        let mut zone = ZoneState::from_remote("example.com".to_owned(), 3600, BTreeMap::new());

        assert!(
            zone.upsert_local(
                None,
                RrsetKey::new("invalid.", "A"),
                RrsetData::new(3600, vec!["192.0.2.1".to_owned()]),
            )
            .is_err()
        );

        assert!(
            zone.upsert_local(
                None,
                RrsetKey::new("www", "A"),
                RrsetData::new(86_401, vec!["192.0.2.1".to_owned()]),
            )
            .is_err()
        );

        assert!(
            zone.set_ttl_bulk(&[RrsetKey::new("www", "A")], 86_401)
                .is_err()
        );
    }

    #[test]
    fn timestamp_relative_formats_units() {
        let now = 1_700_000_000;
        let ts = |delta| Timestamp {
            unix_secs: now - delta,
            formatted: String::new(),
        };
        assert_eq!(ts(0).relative(now), "just now");
        assert_eq!(ts(59).relative(now), "just now");
        assert_eq!(ts(120).relative(now), "2m ago");
        assert_eq!(ts(7_200).relative(now), "2h ago");
        assert_eq!(ts(86_400 * 5).relative(now), "5d ago");
        assert_eq!(ts(86_400 * 65).relative(now), "2mo ago");
        assert_eq!(ts(86_400 * 400).relative(now), "1y ago");
    }

    #[test]
    fn sort_rows_orders_by_name_touched_created_and_type() {
        let mk = |sub: &str, rtype: &str, created: i64, touched: Option<i64>| ZoneRow {
            key: RrsetKey::new(sub, rtype),
            status: RowStatus::Synced,
            remote: Some(RrsetData::new(3600, vec!["192.0.2.1".to_owned()])),
            local: Some(RrsetData::new(3600, vec!["192.0.2.1".to_owned()])),
            meta: Some(RrsetMeta {
                name: format!("{sub}.example.com."),
                created: Timestamp {
                    unix_secs: created,
                    formatted: String::new(),
                },
                touched: touched.map(|t| Timestamp {
                    unix_secs: t,
                    formatted: String::new(),
                }),
            }),
        };

        let mut rows = vec![
            mk("b", "TXT", 100, Some(300)),
            mk("a", "A", 200, Some(250)),
            ZoneRow {
                key: RrsetKey::new("c", "MX"),
                status: RowStatus::Added,
                remote: None,
                local: Some(RrsetData::new(3600, vec!["10 mail.example.com.".to_owned()])),
                meta: None,
            },
        ];

        sort_rows(&mut rows, ZoneSort::Name);
        assert_eq!(
            rows.iter().map(|r| r.key.subname.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );

        sort_rows(&mut rows, ZoneSort::Touched);
        assert_eq!(
            rows.iter().map(|r| r.key.subname.as_str()).collect::<Vec<_>>(),
            vec!["b", "a", "c"]
        );

        sort_rows(&mut rows, ZoneSort::Created);
        assert_eq!(
            rows.iter().map(|r| r.key.subname.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );

        sort_rows(&mut rows, ZoneSort::Type);
        assert_eq!(
            rows.iter().map(|r| r.key.rtype.as_str()).collect::<Vec<_>>(),
            vec!["A", "MX", "TXT"]
        );
    }
}
