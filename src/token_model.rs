use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use desec::api::tokens::{NewTokenPolicy, TokenPolicy, TokenPolicyPatch, TokenUpdate};
use desec::{DjangoDuration, RecordType, Subname};
use ipnet::IpNet;
use uuid::Uuid;

pub const MAX_TOKEN_NAME_LEN: usize = 178;

/// Normalizes a user-entered tag (`"#Traefik"` -> `Some("traefik")`).
pub fn normalize_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('#');
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Splits trailing `#tag` tokens from a deSEC token `name`.
pub fn parse_name_and_tags(raw: &str) -> (String, Vec<String>) {
    let words: Vec<&str> = raw.split_whitespace().collect();
    let mut split_idx = words.len();
    while split_idx > 0 {
        let w = words[split_idx - 1];
        if w.starts_with('#') && normalize_tag(w).is_some() {
            split_idx -= 1;
        } else {
            break;
        }
    }

    let base_name = words[..split_idx].join(" ");
    let mut tags = Vec::new();
    for w in &words[split_idx..] {
        if let Some(tag) = normalize_tag(w)
            && !tags.contains(&tag)
        {
            tags.push(tag);
        }
    }
    (base_name, tags)
}

/// Serializes a base name and tags back into deSEC's `name` field (`<= 178` chars).
pub fn format_name_with_tags(base_name: &str, tags: &[String]) -> Result<String, String> {
    let mut parts: Vec<String> = Vec::new();
    let trimmed = base_name.trim();
    if !trimmed.is_empty() {
        parts.push(trimmed.to_owned());
    }
    let mut seen = BTreeSet::new();
    for raw in tags {
        let tag = normalize_tag(raw)
            .ok_or_else(|| format!("Invalid tag '{raw}' (use letters, digits, '-' or '_')."))?;
        if seen.insert(tag.clone()) {
            parts.push(format!("#{tag}"));
        }
    }

    let combined = parts.join(" ");
    if combined.len() > MAX_TOKEN_NAME_LEN {
        return Err(format!(
            "Token name with tags exceeds deSEC's {MAX_TOKEN_NAME_LEN}-character limit."
        ));
    }
    Ok(combined)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: Uuid,
    pub name: String,
    pub created: String,
    pub last_used: Option<String>,
    pub is_valid: bool,
    pub perm_create_domain: bool,
    pub perm_delete_domain: bool,
    pub perm_manage_tokens: bool,
    pub auto_policy: bool,
    pub allowed_subnets: Vec<String>,
    pub max_age_secs: Option<u64>,
    pub max_unused_secs: Option<u64>,
}

/// Structured input for an optional duration (`max_age` or `max_unused_period`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurationDraft {
    pub enabled: bool,
    pub days: String,
    pub hours: String,
    pub minutes: String,
}

impl DurationDraft {
    pub fn from_secs(secs: Option<u64>) -> Self {
        match secs {
            None => Self {
                enabled: false,
                days: "0".to_owned(),
                hours: "0".to_owned(),
                minutes: "0".to_owned(),
            },
            Some(total) => {
                let days = total / 86_400;
                let rem = total % 86_400;
                let hours = rem / 3_600;
                let minutes = (rem % 3_600) / 60;
                Self {
                    enabled: true,
                    days: days.to_string(),
                    hours: hours.to_string(),
                    minutes: minutes.to_string(),
                }
            }
        }
    }

    pub fn parse_secs(&self, label: &str) -> Result<Option<u64>, String> {
        if !self.enabled {
            return Ok(None);
        }
        let d = parse_u64_or_zero(&self.days, label)?;
        let h = parse_u64_or_zero(&self.hours, label)?;
        let m = parse_u64_or_zero(&self.minutes, label)?;

        let total = d
            .checked_mul(86_400)
            .and_then(|s| h.checked_mul(3_600).and_then(|hs| s.checked_add(hs)))
            .and_then(|s| m.checked_mul(60).and_then(|ms| s.checked_add(ms)))
            .ok_or_else(|| format!("{label}: duration overflow."))?;

        if total == 0 {
            return Err(format!("{label}: must be greater than 0 minutes."));
        }
        Ok(Some(total))
    }
}

fn parse_u64_or_zero(raw: &str, label: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| format!("{label}: '{trimmed}' is not a valid number."))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenDraft {
    pub name: String,
    pub tags: Vec<String>,
    pub tag_input: String,
    pub perm_create_domain: bool,
    pub perm_delete_domain: bool,
    pub perm_manage_tokens: bool,
    pub auto_policy: bool,
    pub allowed_subnets: Vec<String>,
    pub max_age: DurationDraft,
    pub max_unused: DurationDraft,
}

impl TokenDraft {
    pub fn from_info(info: &TokenInfo) -> Self {
        let (name, tags) = parse_name_and_tags(&info.name);
        Self {
            name,
            tags,
            tag_input: String::new(),
            perm_create_domain: info.perm_create_domain,
            perm_delete_domain: info.perm_delete_domain,
            perm_manage_tokens: info.perm_manage_tokens,
            auto_policy: info.auto_policy,
            allowed_subnets: info.allowed_subnets.clone(),
            max_age: DurationDraft::from_secs(info.max_age_secs),
            max_unused: DurationDraft::from_secs(info.max_unused_secs),
        }
    }

    pub fn add_tags_from_input(&mut self) {
        for part in self
            .tag_input
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
        {
            if let Some(tag) = normalize_tag(part)
                && !self.tags.contains(&tag)
            {
                self.tags.push(tag);
            }
        }
        self.tag_input.clear();
    }

    pub fn is_dirty(&self, remote: &TokenInfo) -> bool {
        let formatted_name = format_name_with_tags(&self.name, &self.tags);
        if formatted_name.as_deref() != Ok(remote.name.as_str())
            || self.perm_create_domain != remote.perm_create_domain
            || self.perm_delete_domain != remote.perm_delete_domain
            || self.perm_manage_tokens != remote.perm_manage_tokens
            || self.auto_policy != remote.auto_policy
        {
            return true;
        }

        let norm_subnets = normalized_subnets_raw(&self.allowed_subnets);
        if norm_subnets != remote.allowed_subnets {
            return true;
        }

        match self.max_age.parse_secs("Max age") {
            Ok(secs) if secs != remote.max_age_secs => return true,
            Err(_) => return true,
            _ => {}
        }

        match self.max_unused.parse_secs("Max unused period") {
            Ok(secs) if secs != remote.max_unused_secs => return true,
            Err(_) => return true,
            _ => {}
        }

        false
    }

    /// Validates draft fields and builds a minimal `TokenUpdate` containing only changed fields.
    pub fn build_patch(&self, remote: &TokenInfo) -> Result<Option<TokenUpdate>, String> {
        let mut update = TokenUpdate::new();
        let mut changed = false;

        let encoded_name = format_name_with_tags(&self.name, &self.tags)?;
        if encoded_name != remote.name {
            update = update.name(encoded_name);
            changed = true;
        }
        if self.perm_create_domain != remote.perm_create_domain {
            update = update.perm_create_domain(self.perm_create_domain);
            changed = true;
        }
        if self.perm_delete_domain != remote.perm_delete_domain {
            update = update.perm_delete_domain(self.perm_delete_domain);
            changed = true;
        }
        if self.perm_manage_tokens != remote.perm_manage_tokens {
            update = update.perm_manage_tokens(self.perm_manage_tokens);
            changed = true;
        }
        if self.auto_policy != remote.auto_policy {
            update = update.auto_policy(self.auto_policy);
            changed = true;
        }

        let validated_subnets = validate_subnets(&self.allowed_subnets)?;
        if validated_subnets != remote.allowed_subnets {
            update = update.allowed_subnets(validated_subnets);
            changed = true;
        }

        let max_age_secs = self.max_age.parse_secs("Max age")?;
        if max_age_secs != remote.max_age_secs {
            update = match max_age_secs {
                Some(secs) => update.max_age(DjangoDuration::new(Duration::from_secs(secs))),
                None => update.clear_max_age(),
            };
            changed = true;
        }

        let max_unused_secs = self.max_unused.parse_secs("Max unused period")?;
        if max_unused_secs != remote.max_unused_secs {
            update = match max_unused_secs {
                Some(secs) => {
                    update.max_unused_period(DjangoDuration::new(Duration::from_secs(secs)))
                }
                None => update.clear_max_unused_period(),
            };
            changed = true;
        }

        Ok(changed.then_some(update))
    }
}

fn normalized_subnets_raw(subnets: &[String]) -> Vec<String> {
    subnets
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_subnet_or_ip(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if let Ok(net) = IpNet::from_str(trimmed) {
        return Ok(net);
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Ok(IpNet::from(ip));
    }
    Err(format!(
        "Invalid IP or CIDR '{trimmed}' (expected e.g. 203.0.113.5, 203.0.113.0/24, or 2001:db8::/32)."
    ))
}

pub fn validate_subnets(subnets: &[String]) -> Result<Vec<String>, String> {
    let cleaned = normalized_subnets_raw(subnets);
    if cleaned.is_empty() {
        return Err("At least one allowed IP or subnet is required.".to_owned());
    }
    let mut out = Vec::with_capacity(cleaned.len());
    for raw in cleaned {
        let net = parse_subnet_or_ip(&raw)?;
        let canonical = net.to_string();
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

/// Identifies the `(domain, subname, type)` scope of an RRset token policy.
/// `None` in any position means wildcard ("any").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicySelector {
    pub domain: Option<String>,
    pub subname: Option<String>,
    pub rtype: Option<String>,
}

impl PolicySelector {
    pub fn default_selector() -> Self {
        Self {
            domain: None,
            subname: None,
            rtype: None,
        }
    }

    pub fn new(domain: Option<String>, subname: Option<String>, rtype: Option<String>) -> Self {
        let domain = domain
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty() && d != "*");
        let subname = if domain.is_some() {
            subname.and_then(|s| Self::parse_subname_input(&s))
        } else {
            None
        };
        let rtype = rtype
            .map(|t| t.trim().to_ascii_uppercase())
            .filter(|t| !t.is_empty() && t != "*");

        Self {
            domain,
            subname,
            rtype,
        }
    }

    /// Converts user input from a single subname field into `Option<String>`:
    /// - `""` or `"*"` -> `None` (Any subname)
    /// - `"@"` -> `Some("")` (Zone apex)
    /// - `"www"` -> `Some("www")`
    pub fn parse_subname_input(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "*" {
            None
        } else if trimmed == "@" {
            Some(String::new())
        } else {
            Some(trimmed.to_ascii_lowercase())
        }
    }

    /// Formats `self.subname` for editing in a single text box.
    pub fn editable_subname_text(&self) -> String {
        match self.subname.as_deref() {
            None => String::new(),
            Some("") => "@".to_owned(),
            Some(s) => s.to_owned(),
        }
    }

    pub fn is_default(&self) -> bool {
        self.domain.is_none() && self.subname.is_none() && self.rtype.is_none()
    }

    /// Precedence rank matching deSEC's specificity order (`domain` > `subname` > `type`).
    pub fn specificity_rank(&self) -> u8 {
        match (
            self.domain.is_some(),
            self.subname.is_some(),
            self.rtype.is_some(),
        ) {
            (true, true, true) => 5,
            (true, true, false) => 4,
            (true, false, true) => 3,
            (true, false, false) => 2,
            (false, false, true) => 1,
            _ => 0,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.domain.is_none() && self.subname.is_some() {
            return Err("A subname can only be set when a specific domain is selected.".to_owned());
        }
        if let Some(sub) = &self.subname {
            Subname::new(sub).map_err(|e| format!("Policy subname: {e}"))?;
        }
        if let Some(rt) = &self.rtype {
            RecordType::from_str(rt).map_err(|e| format!("Policy record type: {e}"))?;
        }
        Ok(())
    }

    pub fn display_domain(&self) -> &str {
        self.domain.as_deref().unwrap_or("* (Any domain)")
    }

    pub fn display_subname(&self) -> &str {
        match self.subname.as_deref() {
            None => "* (Any)",
            Some("") => "@ (Apex)",
            Some(s) => s,
        }
    }

    pub fn display_type(&self) -> &str {
        self.rtype.as_deref().unwrap_or("* (Any)")
    }
}

impl Ord for PolicySelector {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .specificity_rank()
            .cmp(&self.specificity_rank())
            .then_with(|| self.domain.cmp(&other.domain))
            .then_with(|| self.subname.cmp(&other.subname))
            .then_with(|| self.rtype.cmp(&other.rtype))
    }
}

impl PartialOrd for PolicySelector {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// One RRset scoping policy rule (either loaded from deSEC or staged locally).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub id: Option<Uuid>,
    pub selector: PolicySelector,
    pub perm_write: bool,
}

impl PolicyRule {
    pub fn from_api(policy: &TokenPolicy) -> Self {
        Self {
            id: Some(policy.id),
            selector: PolicySelector {
                domain: policy.domain.clone(),
                subname: policy.subname.as_ref().map(|s| s.as_payload().to_owned()),
                rtype: policy.record_type.as_ref().map(|t| t.as_str().to_owned()),
            },
            perm_write: policy.perm_write,
        }
    }

    pub fn to_new_policy(&self) -> Result<NewTokenPolicy, String> {
        self.selector.validate()?;
        let subname = match &self.selector.subname {
            Some(s) => Some(Subname::new(s).map_err(|e| format!("{e}"))?),
            None => None,
        };
        let record_type = match &self.selector.rtype {
            Some(t) => Some(RecordType::from_str(t).map_err(|e| format!("{e}"))?),
            None => None,
        };
        Ok(NewTokenPolicy {
            domain: self.selector.domain.clone(),
            subname,
            record_type,
            perm_write: self.perm_write,
        })
    }
}

/// High-level scoping posture of a token's RRset policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyScopeMode {
    /// No policies attached at all -> full write access to all domains/records.
    Unrestricted,
    /// Default policy with `perm_write = false` (whitelist model).
    DenyByDefault,
    /// Default policy with `perm_write = true` (blacklist model).
    AllowByDefault,
}

/// Ordered API operations produced by `TokenPolicyState::build_api_ops`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyApiOp {
    Create(NewTokenPolicy),
    Update { id: Uuid, patch: TokenPolicyPatch },
    Delete(Uuid),
}

/// Holds remote and local RRset policy snapshots for a single token.
#[derive(Debug, Clone, Default)]
pub struct TokenPolicyState {
    pub remote: Vec<PolicyRule>,
    pub local: Vec<PolicyRule>,
}

impl TokenPolicyState {
    pub fn from_remote(policies: Vec<PolicyRule>) -> Self {
        Self {
            local: policies.clone(),
            remote: policies,
        }
    }

    pub fn scope_mode(&self) -> PolicyScopeMode {
        match self.local.iter().find(|r| r.selector.is_default()) {
            None => PolicyScopeMode::Unrestricted,
            Some(def) if def.perm_write => PolicyScopeMode::AllowByDefault,
            Some(_) => PolicyScopeMode::DenyByDefault,
        }
    }

    pub fn set_scope_mode(&mut self, mode: PolicyScopeMode) {
        match mode {
            PolicyScopeMode::Unrestricted => {
                self.local.clear();
            }
            PolicyScopeMode::DenyByDefault | PolicyScopeMode::AllowByDefault => {
                let perm_write = mode == PolicyScopeMode::AllowByDefault;
                if let Some(def) = self.local.iter_mut().find(|r| r.selector.is_default()) {
                    def.perm_write = perm_write;
                } else {
                    let remote_def_id = self
                        .remote
                        .iter()
                        .find(|r| r.selector.is_default())
                        .and_then(|r| r.id);
                    self.local.push(PolicyRule {
                        id: remote_def_id,
                        selector: PolicySelector::default_selector(),
                        perm_write,
                    });
                }
            }
        }
    }

    pub fn discard(&mut self) {
        self.local = self.remote.clone();
    }

    fn map_by_selector(rules: &[PolicyRule]) -> BTreeMap<PolicySelector, bool> {
        rules
            .iter()
            .map(|r| (r.selector.clone(), r.perm_write))
            .collect()
    }

    pub fn is_dirty(&self) -> bool {
        if self.local.len() != self.remote.len() {
            return true;
        }
        Self::map_by_selector(&self.local) != Self::map_by_selector(&self.remote)
    }

    pub fn pending_change_count(&self) -> usize {
        let rem = Self::map_by_selector(&self.remote);
        let loc = Self::map_by_selector(&self.local);
        let mut changes = 0;
        for (sel, perm) in &rem {
            if loc.get(sel) != Some(perm) {
                changes += 1;
            }
        }
        for sel in loc.keys() {
            if !rem.contains_key(sel) {
                changes += 1;
            }
        }
        changes
    }

    /// Validates the staged policies and produces an ordered sequence of API operations that
    /// satisfies deSEC's default-policy lifecycle constraints:
    /// 1. Create default policy first (before any specific policies).
    /// 2. Apply specific policy deletions, updates, and creations.
    /// 3. Update default policy or delete it last (only after all specific policies are removed).
    pub fn build_api_ops(&self, auto_policy: bool) -> Result<Vec<PolicyApiOp>, String> {
        let mut seen = BTreeSet::new();
        for rule in &self.local {
            rule.selector.validate()?;
            if !seen.insert(rule.selector.clone()) {
                return Err(format!(
                    "Duplicate policy for {} / {} / {}.",
                    rule.selector.display_domain(),
                    rule.selector.display_subname(),
                    rule.selector.display_type()
                ));
            }
        }

        let local_default = self.local.iter().find(|r| r.selector.is_default());
        let has_specific_local = self.local.iter().any(|r| !r.selector.is_default());
        if has_specific_local && local_default.is_none() {
            return Err("A default policy is required when specific policies exist.".to_owned());
        }

        if auto_policy && local_default.is_none_or(|d| d.perm_write) {
            return Err(
                "Auto-policy requires a 'Deny by default' policy (perm_write = false).".to_owned(),
            );
        }

        let remote_default = self.remote.iter().find(|r| r.selector.is_default());
        let mut ops = Vec::new();

        // Step 1: If transitioning from Unrestricted -> Scoped, create the default policy first.
        if remote_default.is_none()
            && let Some(def) = local_default
        {
            ops.push(PolicyApiOp::Create(def.to_new_policy()?));
        }

        // Step 2: Update default policy if it already exists on remote and changed.
        if let (Some(rem_def), Some(loc_def)) = (remote_default, local_default)
            && rem_def.perm_write != loc_def.perm_write
            && let Some(id) = rem_def.id
        {
            ops.push(PolicyApiOp::Update {
                id,
                patch: TokenPolicyPatch::new().perm_write(loc_def.perm_write),
            });
        }

        // Step 3: Diff specific policies by selector.
        let remote_specific: BTreeMap<&PolicySelector, &PolicyRule> = self
            .remote
            .iter()
            .filter(|r| !r.selector.is_default())
            .map(|r| (&r.selector, r))
            .collect();
        let local_specific: BTreeMap<&PolicySelector, &PolicyRule> = self
            .local
            .iter()
            .filter(|r| !r.selector.is_default())
            .map(|r| (&r.selector, r))
            .collect();

        // 3a. Delete removed specific policies first.
        for (sel, rem) in &remote_specific {
            if !local_specific.contains_key(sel)
                && let Some(id) = rem.id
            {
                ops.push(PolicyApiOp::Delete(id));
            }
        }

        // 3b. Update modified specific policies (same selector, different perm_write).
        for (sel, loc) in &local_specific {
            if let Some(rem) = remote_specific.get(sel)
                && rem.perm_write != loc.perm_write
                && let Some(id) = rem.id
            {
                ops.push(PolicyApiOp::Update {
                    id,
                    patch: TokenPolicyPatch::new().perm_write(loc.perm_write),
                });
            }
        }

        // 3c. Create newly added specific policies.
        for (sel, loc) in &local_specific {
            if !remote_specific.contains_key(sel) {
                ops.push(PolicyApiOp::Create(loc.to_new_policy()?));
            }
        }

        // Step 4: If transitioning from Scoped -> Unrestricted, delete the default policy LAST.
        if local_default.is_none()
            && let Some(rem_def) = remote_default
            && let Some(id) = rem_def.id
        {
            ops.push(PolicyApiOp::Delete(id));
        }

        Ok(ops)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_api_ops_orders_default_policy_creation_first_and_deletion_last() {
        // Unrestricted -> Scoped: default policy MUST be created before specific ones.
        let mut state = TokenPolicyState::from_remote(Vec::new());
        state.set_scope_mode(PolicyScopeMode::DenyByDefault);
        state.local.push(PolicyRule {
            id: None,
            selector: PolicySelector::new(
                Some("example.com".to_owned()),
                Some("_acme-challenge".to_owned()),
                Some("TXT".to_owned()),
            ),
            perm_write: true,
        });

        let ops = state.build_api_ops(false).unwrap();
        assert_eq!(ops.len(), 2);
        match &ops[0] {
            PolicyApiOp::Create(p) => {
                assert!(p.domain.is_none() && p.subname.is_none() && p.record_type.is_none());
                assert!(!p.perm_write);
            }
            other => panic!("expected default Create first, got {other:?}"),
        }
        match &ops[1] {
            PolicyApiOp::Create(p) => {
                assert_eq!(p.domain.as_deref(), Some("example.com"));
                assert_eq!(
                    p.subname.as_ref().map(Subname::as_payload),
                    Some("_acme-challenge")
                );
                assert_eq!(p.record_type, Some(RecordType::TXT));
                assert!(p.perm_write);
            }
            other => panic!("expected specific Create second, got {other:?}"),
        }

        // Scoped -> Unrestricted: specific policies MUST be deleted before default policy.
        let def_id = Uuid::from_u128(1);
        let spec_id = Uuid::from_u128(2);
        let mut scoped = TokenPolicyState::from_remote(vec![
            PolicyRule {
                id: Some(def_id),
                selector: PolicySelector::default_selector(),
                perm_write: false,
            },
            PolicyRule {
                id: Some(spec_id),
                selector: PolicySelector::new(Some("example.com".to_owned()), None, None),
                perm_write: true,
            },
        ]);
        scoped.set_scope_mode(PolicyScopeMode::Unrestricted);

        let del_ops = scoped.build_api_ops(false).unwrap();
        assert_eq!(
            del_ops,
            vec![PolicyApiOp::Delete(spec_id), PolicyApiOp::Delete(def_id)]
        );
    }

    #[test]
    fn validates_auto_policy_subnets_and_durations() {
        // auto_policy requires DenyByDefault.
        let mut state = TokenPolicyState::from_remote(Vec::new());
        state.set_scope_mode(PolicyScopeMode::AllowByDefault);
        assert!(state.build_api_ops(true).is_err());

        state.set_scope_mode(PolicyScopeMode::DenyByDefault);
        assert!(state.build_api_ops(true).is_ok());

        // Subnet validation (supports bare IPs and CIDRs).
        assert_eq!(
            validate_subnets(&["203.0.113.5".to_owned(), "::/0".to_owned()]).unwrap(),
            vec!["203.0.113.5/32", "::/0"]
        );
        assert!(validate_subnets(&["not-a-cidr".to_owned()]).is_err());
        assert!(validate_subnets(&[]).is_err());

        // Duration draft roundtrip.
        let mut dur = DurationDraft::from_secs(Some(7 * 86_400 + 3_600 + 180));
        assert_eq!(dur.days, "7");
        assert_eq!(dur.hours, "1");
        assert_eq!(dur.minutes, "3");
        assert_eq!(
            dur.parse_secs("Max age").unwrap(),
            Some(7 * 86_400 + 3_600 + 180)
        );

        dur.enabled = false;
        assert_eq!(dur.parse_secs("Max age").unwrap(), None);
    }

    #[test]
    fn parses_and_formats_token_tags_within_desec_limit() {
        let (base, tags) = parse_name_and_tags("edge-eu #Traefik #prod #traefik");
        assert_eq!(base, "edge-eu");
        assert_eq!(tags, vec!["traefik", "prod"]);

        let formatted = format_name_with_tags(&base, &tags).unwrap();
        assert_eq!(formatted, "edge-eu #traefik #prod");

        let (plain_base, plain_tags) = parse_name_and_tags("plain token name");
        assert_eq!(plain_base, "plain token name");
        assert!(plain_tags.is_empty());

        let too_long = "a".repeat(MAX_TOKEN_NAME_LEN);
        assert!(format_name_with_tags(&too_long, &["traefik".to_owned()]).is_err());
    }
}
