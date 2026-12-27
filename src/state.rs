use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::model::{
    AccountMeta, DomainDetails, DomainSummary, RrsetData, RrsetKey, RrsetMeta, Timestamp,
    ZoneSort, ZoneState,
};
use crate::token::AccountSource;
use crate::token_model::{PolicyRule, TokenDraft, TokenInfo, TokenPolicyState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccountViewMode {
    #[default]
    Zones,
    Tokens,
}

/// In-RAM state for a single deSEC token and its lazily-loaded scoping policies.
#[derive(Debug, Clone)]
pub struct TokenEntry {
    pub remote: TokenInfo,
    pub draft: TokenDraft,
    pub policies: Option<TokenPolicyState>,
    pub loading_policies: bool,
    pub saving: bool,
    pub error: Option<String>,
}

impl TokenEntry {
    pub fn from_info(info: TokenInfo) -> Self {
        let draft = TokenDraft::from_info(&info);
        Self {
            remote: info,
            draft,
            policies: None,
            loading_policies: false,
            saving: false,
            error: None,
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.draft.is_dirty(&self.remote)
            || self
                .policies
                .as_ref()
                .is_some_and(TokenPolicyState::is_dirty)
    }

    pub fn pending_changes(&self) -> usize {
        let token_changed = usize::from(self.draft.is_dirty(&self.remote));
        let policy_changes = self
            .policies
            .as_ref()
            .map_or(0, TokenPolicyState::pending_change_count);
        token_changed + policy_changes
    }

    pub fn discard_changes(&mut self) {
        self.draft = TokenDraft::from_info(&self.remote);
        if let Some(p) = &mut self.policies {
            p.discard();
        }
        self.error = None;
    }

    pub fn apply_saved(&mut self, info: TokenInfo, policies: Vec<PolicyRule>) {
        self.draft = TokenDraft::from_info(&info);
        self.remote = info;
        self.policies = Some(TokenPolicyState::from_remote(policies));
        self.loading_policies = false;
        self.saving = false;
        self.error = None;
    }
}

#[derive(Debug, Clone, Default)]
pub struct TokenManagerState {
    pub loaded: bool,
    pub loading: bool,
    pub creating: bool,
    pub permission_denied: bool,
    pub error: Option<String>,
    pub tokens: Vec<TokenEntry>,
    pub selected_token_id: Option<Uuid>,
    pub tag_filter: Option<String>,
}

impl TokenManagerState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn available_tags(&self) -> Vec<String> {
        let mut tags = BTreeSet::new();
        for entry in &self.tokens {
            for tag in &entry.draft.tags {
                tags.insert(tag.clone());
            }
        }
        tags.into_iter().collect()
    }

    pub fn selected(&self) -> Option<&TokenEntry> {
        let id = self.selected_token_id?;
        self.tokens.iter().find(|t| t.remote.id == id)
    }

    pub fn entry_mut(&mut self, id: Uuid) -> Option<&mut TokenEntry> {
        self.tokens.iter_mut().find(|t| t.remote.id == id)
    }

    pub fn is_busy(&self) -> bool {
        self.loading
            || self.creating
            || self
                .selected()
                .is_some_and(|t| t.loading_policies || t.saving)
    }

    pub fn is_dirty(&self) -> bool {
        self.tokens.iter().any(TokenEntry::is_dirty)
    }

    pub fn pending_changes(&self) -> usize {
        self.tokens.iter().map(TokenEntry::pending_changes).sum()
    }

    /// Merges a fresh token list from deSEC while preserving any staged local edits on existing tokens.
    pub fn sync_tokens(&mut self, fresh: Vec<TokenInfo>) {
        let mut existing: BTreeMap<Uuid, TokenEntry> =
            self.tokens.drain(..).map(|e| (e.remote.id, e)).collect();

        for info in fresh {
            if let Some(mut old) = existing.remove(&info.id) {
                let was_draft_dirty = old.draft.is_dirty(&old.remote);
                old.remote = info.clone();
                if !was_draft_dirty {
                    old.draft = TokenDraft::from_info(&info);
                }
                self.tokens.push(old);
            } else {
                self.tokens.push(TokenEntry::from_info(info));
            }
        }

        self.loaded = true;
        self.loading = false;
        self.permission_denied = false;
        self.error = None;

        let selected_valid = self
            .selected_token_id
            .is_some_and(|id| self.tokens.iter().any(|t| t.remote.id == id));
        if !selected_valid {
            self.selected_token_id = self.tokens.first().map(|t| t.remote.id);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Connected,
    Expired,
}

impl ConnectionState {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Connected => "Connected",
            Self::Expired => "Expired",
        }
    }
}

/// Ephemeral in-RAM state for a single DNS domain (never persisted to disk).
#[derive(Debug, Clone)]
pub struct DomainState {
    pub name: String,
    pub minimum_ttl: u32,
    pub created: Option<Timestamp>,
    pub published: Option<Timestamp>,
    pub touched: Option<Timestamp>,
    pub details: Option<DomainDetails>,
    pub loading_details: bool,
    pub details_error: Option<String>,
    pub loading: bool,
    pub busy_label: Option<String>,
    pub status_message: String,
    pub error: Option<String>,
    pub zone: Option<ZoneState>,

    pub search_query: String,
    pub type_filter: String,
    pub sort: ZoneSort,
    pub changes_only: bool,
    pub selected_keys: BTreeSet<RrsetKey>,
    pub bulk_ttl_input: String,
}

impl DomainState {
    pub fn new(summary: DomainSummary) -> Self {
        let bulk_ttl_input = summary.minimum_ttl.max(3600).to_string();
        Self {
            name: summary.name,
            minimum_ttl: summary.minimum_ttl,
            created: summary.created,
            published: summary.published,
            touched: summary.touched,
            details: None,
            loading_details: false,
            details_error: None,
            loading: false,
            busy_label: None,
            status_message: "Not loaded".to_owned(),
            error: None,
            zone: None,
            search_query: String::new(),
            type_filter: "All".to_owned(),
            sort: ZoneSort::Name,
            changes_only: false,
            selected_keys: BTreeSet::new(),
            bulk_ttl_input,
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.zone.as_ref().is_some_and(ZoneState::is_dirty)
    }

    pub fn pending_changes(&self) -> usize {
        self.zone.as_ref().map_or(0, |z| z.summary().total())
    }

    /// Replaces the authoritative zone snapshot while keeping search/filter inputs intact.
    pub fn apply_loaded_zone(
        &mut self,
        minimum_ttl: u32,
        rrsets: BTreeMap<RrsetKey, RrsetData>,
        meta: BTreeMap<RrsetKey, RrsetMeta>,
        status_message: String,
    ) {
        self.minimum_ttl = minimum_ttl;
        self.zone = Some(ZoneState::from_remote_with_meta(
            self.name.clone(),
            minimum_ttl,
            rrsets,
            meta,
        ));
        self.selected_keys.clear();
        self.loading = false;
        self.busy_label = None;
        self.error = None;
        self.status_message = status_message;
    }

    /// Marks the current local state as committed to remote when a bulk write succeeded
    /// but the follow-up zone refresh failed.
    pub fn mark_local_as_synced(
        &mut self,
        minimum_ttl: u32,
        status_message: String,
        warning: Option<String>,
    ) {
        self.minimum_ttl = minimum_ttl;
        if let Some(zone) = &mut self.zone {
            zone.minimum_ttl = minimum_ttl;
            zone.remote = zone.local.clone();
        }
        self.selected_keys.clear();
        self.loading = false;
        self.busy_label = None;
        self.error = warning;
        self.status_message = status_message;
    }
}

/// Ephemeral in-RAM session state for one deSEC account/token tab.
#[derive(Debug, Clone)]
pub struct AccountState {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub meta: Option<AccountMeta>,
    pub source: AccountSource,

    pub connection: ConnectionState,
    pub busy_label: Option<String>,
    pub status_message: String,
    pub error: Option<String>,

    pub domains: BTreeMap<String, DomainState>,
    pub active_domain: Option<String>,

    pub view_mode: AccountViewMode,
    pub token_manager: TokenManagerState,
}

impl AccountState {
    pub fn new_session(
        id: String,
        label: String,
        email: Option<String>,
        meta: Option<AccountMeta>,
        source: AccountSource,
        status_message: String,
    ) -> Self {
        Self {
            id,
            label,
            email,
            meta,
            source,
            connection: ConnectionState::Connected,
            busy_label: None,
            status_message,
            error: None,
            domains: BTreeMap::new(),
            active_domain: None,
            view_mode: AccountViewMode::Zones,
            token_manager: TokenManagerState::new(),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connection == ConnectionState::Connected
    }

    pub fn is_account_busy(&self) -> bool {
        self.busy_label.is_some()
    }

    pub fn is_active_busy(&self) -> bool {
        self.is_account_busy()
            || match self.view_mode {
                AccountViewMode::Zones => self.active_domain().is_some_and(|d| d.loading),
                AccountViewMode::Tokens => self.token_manager.is_busy(),
            }
    }

    pub fn active_domain(&self) -> Option<&DomainState> {
        let name = self.active_domain.as_deref()?;
        self.domains.get(name)
    }

    pub fn active_domain_mut(&mut self) -> Option<&mut DomainState> {
        let name = self.active_domain.as_deref()?;
        self.domains.get_mut(name)
    }

    pub fn is_dirty(&self) -> bool {
        self.domains.values().any(DomainState::is_dirty) || self.token_manager.is_dirty()
    }

    pub fn dirty_domain_count(&self) -> usize {
        self.domains.values().filter(|d| d.is_dirty()).count()
    }

    pub fn pending_changes(&self) -> usize {
        self.domains
            .values()
            .map(DomainState::pending_changes)
            .sum::<usize>()
            + self.token_manager.pending_changes()
    }

    /// Merges fresh deSEC domain summaries into `self.domains` without discarding
    /// existing per-domain RAM state (filters, search, selection, staged edits).
    pub fn sync_domains(&mut self, summaries: Vec<DomainSummary>) {
        let valid: BTreeSet<String> = summaries.iter().map(|s| s.name.clone()).collect();
        self.domains.retain(|name, _| valid.contains(name));

        for summary in summaries {
            match self.domains.get_mut(&summary.name) {
                Some(existing) => {
                    existing.minimum_ttl = summary.minimum_ttl;
                    existing.created = summary.created;
                    existing.published = summary.published;
                    existing.touched = summary.touched;
                    if let Some(zone) = &mut existing.zone {
                        zone.minimum_ttl = summary.minimum_ttl;
                    }
                }
                None => {
                    self.domains
                        .insert(summary.name.clone(), DomainState::new(summary));
                }
            }
        }

        let active_still_valid = self
            .active_domain
            .as_deref()
            .is_some_and(|name| self.domains.contains_key(name));
        if !active_still_valid {
            self.active_domain = self.domains.keys().next().cloned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_account() -> AccountState {
        AccountState::new_session(
            "acc-1".to_owned(),
            "alice@example.com".to_owned(),
            Some("alice@example.com".to_owned()),
            None,
            AccountSource::Token,
            "Connected".to_owned(),
        )
    }

    #[test]
    fn sync_domains_preserves_ram_state_and_aggregates_pending_changes() {
        let mut acc = sample_account();
        acc.sync_domains(vec![
            DomainSummary {
                name: "a.example".to_owned(),
                minimum_ttl: 3600,
                created: None,
                published: None,
                touched: None,
            },
            DomainSummary {
                name: "b.example".to_owned(),
                minimum_ttl: 3600,
                created: None,
                published: None,
                touched: None,
            },
        ]);
        assert_eq!(acc.active_domain.as_deref(), Some("a.example"));

        // Populate loaded zones and per-domain RAM filters/edits on both domains.
        let mut rrsets_a = BTreeMap::new();
        rrsets_a.insert(
            RrsetKey::new("", "A"),
            RrsetData::new(3600, vec!["192.0.2.1".to_owned()]),
        );
        let dom_a = acc.domains.get_mut("a.example").unwrap();
        dom_a.search_query = "mail".to_owned();
        dom_a.type_filter = "TXT".to_owned();
        dom_a.changes_only = true;
        dom_a.apply_loaded_zone(3600, rrsets_a, BTreeMap::new(), "loaded".to_owned());
        dom_a
            .zone
            .as_mut()
            .unwrap()
            .upsert_local(
                None,
                RrsetKey::new("www", "A"),
                RrsetData::new(3600, vec!["192.0.2.2".to_owned()]),
            )
            .unwrap();

        let dom_b = acc.domains.get_mut("b.example").unwrap();
        dom_b.apply_loaded_zone(3600, BTreeMap::new(), BTreeMap::new(), "loaded".to_owned());
        dom_b
            .zone
            .as_mut()
            .unwrap()
            .upsert_local(
                None,
                RrsetKey::new("", "TXT"),
                RrsetData::new(3600, vec!["\"hello\"".to_owned()]),
            )
            .unwrap();

        assert!(acc.is_dirty());
        assert_eq!(acc.dirty_domain_count(), 2);
        assert_eq!(acc.pending_changes(), 2);

        // Refreshing domain list updates TTL, adds c.example, removes b.example,
        // and keeps a.example's filters + staged edits intact.
        acc.sync_domains(vec![
            DomainSummary {
                name: "a.example".to_owned(),
                minimum_ttl: 7200,
                created: None,
                published: None,
                touched: None,
            },
            DomainSummary {
                name: "c.example".to_owned(),
                minimum_ttl: 3600,
                created: None,
                published: None,
                touched: None,
            },
        ]);

        assert!(acc.domains.contains_key("a.example"));
        assert!(!acc.domains.contains_key("b.example"));
        assert!(acc.domains.contains_key("c.example"));

        let dom_a = acc.domains.get("a.example").unwrap();
        assert_eq!(dom_a.minimum_ttl, 7200);
        assert_eq!(dom_a.search_query, "mail");
        assert_eq!(dom_a.type_filter, "TXT");
        assert!(dom_a.changes_only);
        assert_eq!(dom_a.pending_changes(), 1);
        assert_eq!(acc.pending_changes(), 1);
    }
}
