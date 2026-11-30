use std::collections::BTreeMap;

use crate::backend::BackendEvent;
use crate::model::DomainSummary;
use crate::state::{AccountState, AccountViewMode, ConnectionState, TokenEntry, TokenManagerState};
use crate::token::{self, AccountSource};
use crate::token_model::TokenPolicyState;
use crate::ui::token_modals::CreatedTokenSecretModal;

use super::DesecApp;

impl DesecApp {
    pub(super) fn handle_backend_events(&mut self) {
        while let Some(event) = self.backend.try_recv() {
            match event {
                BackendEvent::Connected {
                    account_id,
                    email,
                    domains,
                } => self.on_connected(account_id, email, domains),

                BackendEvent::DomainsLoaded {
                    account_id,
                    domains,
                } => {
                    let fetch_domain = if let Some(acc) = self.account_mut(&account_id) {
                        acc.busy_label = None;
                        acc.error = None;
                        acc.sync_domains(domains);
                        acc.status_message = if acc.domains.is_empty() {
                            "No domains in account".to_owned()
                        } else {
                            format!("{} domains", acc.domains.len())
                        };
                        acc.active_domain()
                            .filter(|d| d.zone.is_none() && !d.loading)
                            .map(|d| d.name.clone())
                    } else {
                        None
                    };
                    if let Some(domain) = fetch_domain {
                        self.request_fetch_zone(&account_id, &domain);
                    }
                }

                BackendEvent::ZoneLoaded {
                    account_id,
                    domain,
                    minimum_ttl,
                    rrsets,
                } => {
                    let count = rrsets.len();
                    let is_active_view = self.is_active_domain(&account_id, &domain);
                    if let Some(acc) = self.account_mut(&account_id)
                        && let Some(dom) = acc.domains.get_mut(&domain)
                    {
                        dom.apply_loaded_zone(
                            minimum_ttl,
                            rrsets,
                            format!("{domain} ({count} RRsets)"),
                        );
                    }
                    if is_active_view {
                        self.show_review_modal = false;
                        self.editor_modal = None;
                    }
                }

                BackendEvent::ChangesApplied {
                    account_id,
                    domain,
                    minimum_ttl,
                    applied_count,
                    rrsets,
                    warning,
                } => {
                    let is_active_view = self.is_active_domain(&account_id, &domain);
                    if let Some(acc) = self.account_mut(&account_id)
                        && let Some(dom) = acc.domains.get_mut(&domain)
                    {
                        match rrsets {
                            Some(rrsets) => {
                                let count = rrsets.len();
                                dom.apply_loaded_zone(
                                    minimum_ttl,
                                    rrsets,
                                    format!("Applied {applied_count} to {domain} ({count} RRsets)"),
                                );
                            }
                            None => {
                                dom.mark_local_as_synced(
                                    minimum_ttl,
                                    format!("Applied {applied_count} to {domain}"),
                                    warning,
                                );
                            }
                        }
                    }
                    if is_active_view {
                        self.show_review_modal = false;
                    }
                }

                BackendEvent::TokensLoaded { account_id, tokens } => {
                    let fetch_policies_for = if let Some(acc) = self.account_mut(&account_id) {
                        acc.token_manager.sync_tokens(tokens);
                        acc.token_manager
                            .selected()
                            .filter(|e| e.policies.is_none() && !e.loading_policies)
                            .map(|e| e.remote.id)
                    } else {
                        None
                    };
                    if let Some(token_id) = fetch_policies_for {
                        self.request_fetch_token_policies(&account_id, token_id);
                    }
                }

                BackendEvent::TokensPermissionDenied { account_id } => {
                    if let Some(acc) = self.account_mut(&account_id) {
                        acc.token_manager.loading = false;
                        acc.token_manager.creating = false;
                        acc.token_manager.permission_denied = true;
                        acc.token_manager.error = None;
                    }
                    if let Some(modal) = &mut self.create_token_modal {
                        modal.creating = false;
                        modal.error = Some(
                            "Permission denied (HTTP 403): token lacks perm_manage_tokens."
                                .to_owned(),
                        );
                    }
                }

                BackendEvent::TokenPoliciesLoaded {
                    account_id,
                    token_id,
                    policies,
                } => {
                    if let Some(acc) = self.account_mut(&account_id)
                        && let Some(entry) = acc.token_manager.entry_mut(token_id)
                    {
                        entry.policies = Some(TokenPolicyState::from_remote(policies));
                        entry.loading_policies = false;
                        entry.error = None;
                    }
                }

                BackendEvent::TokenCreated {
                    account_id,
                    token,
                    secret,
                    policies,
                } => {
                    let token_id = token.id;
                    let token_name = token.name.clone();
                    if let Some(acc) = self.account_mut(&account_id) {
                        acc.token_manager.creating = false;
                        let mut entry = TokenEntry::from_info(token);
                        entry.policies = Some(TokenPolicyState::from_remote(policies));
                        acc.token_manager.tokens.insert(0, entry);
                        acc.token_manager.selected_token_id = Some(token_id);
                        acc.token_manager.loaded = true;
                    }
                    self.create_token_modal = None;
                    if let Some(secret) = secret {
                        self.created_secret_modal = Some(CreatedTokenSecretModal {
                            token_name,
                            secret,
                            copied: false,
                        });
                    }
                }

                BackendEvent::TokenSaved {
                    account_id,
                    token,
                    policies,
                } => {
                    if let Some(acc) = self.account_mut(&account_id)
                        && let Some(entry) = acc.token_manager.entry_mut(token.id)
                    {
                        entry.apply_saved(token, policies);
                    }
                }

                BackendEvent::TokenDeleted {
                    account_id,
                    token_id,
                } => {
                    let fetch_next = if let Some(acc) = self.account_mut(&account_id) {
                        acc.token_manager.tokens.retain(|t| t.remote.id != token_id);
                        if acc.token_manager.selected_token_id == Some(token_id) {
                            acc.token_manager.selected_token_id =
                                acc.token_manager.tokens.first().map(|t| t.remote.id);
                        }
                        acc.token_manager
                            .selected()
                            .filter(|e| e.policies.is_none() && !e.loading_policies)
                            .map(|e| e.remote.id)
                    } else {
                        None
                    };
                    if let Some(next_id) = fetch_next {
                        self.request_fetch_token_policies(&account_id, next_id);
                    }
                }

                BackendEvent::TokenError {
                    account_id,
                    token_id,
                    context,
                    message,
                } => {
                    if let Some(modal) = &mut self.create_token_modal
                        && modal.creating
                    {
                        modal.creating = false;
                        modal.error = Some(format!("{context}: {message}"));
                    }
                    if let Some(acc) = self.account_mut(&account_id) {
                        acc.token_manager.loading = false;
                        acc.token_manager.creating = false;
                        if let Some(tid) = token_id
                            && let Some(entry) = acc.token_manager.entry_mut(tid)
                        {
                            entry.loading_policies = false;
                            entry.saving = false;
                            entry.error = Some(format!("{context}: {message}"));
                        } else {
                            acc.token_manager.error = Some(format!("{context}: {message}"));
                        }
                    }
                }

                BackendEvent::Error {
                    account_id,
                    domain,
                    context,
                    message,
                } => {
                    if self
                        .pending_add
                        .as_ref()
                        .is_some_and(|p| p.id == account_id)
                    {
                        self.pending_add = None;
                        if let Some(modal) = &mut self.accounts_modal {
                            modal.connecting = false;
                            modal.error = Some(message);
                        }
                        continue;
                    }

                    let is_active_domain_err = domain
                        .as_deref()
                        .is_some_and(|d| self.is_active_domain(&account_id, d));

                    if let Some(acc) = self.account_mut(&account_id) {
                        if let Some(domain_name) = domain
                            && let Some(dom) = acc.domains.get_mut(&domain_name)
                        {
                            dom.loading = false;
                            dom.busy_label = None;
                            dom.error = Some(format!("{context}: {message}"));
                            dom.status_message = format!("{context} failed");
                        } else {
                            acc.busy_label = None;
                            if acc.connection == ConnectionState::Connecting {
                                acc.connection = ConnectionState::Failed;
                            }
                            acc.error = Some(format!("{context}: {message}"));
                            acc.status_message = format!("{context} failed");
                        }
                    }

                    if is_active_domain_err {
                        self.show_review_modal = false;
                    }
                }
            }
        }
    }

    fn is_active_domain(&self, account_id: &str, domain: &str) -> bool {
        self.active_account_id.as_deref() == Some(account_id)
            && self
                .active_account()
                .and_then(|a| a.active_domain.as_deref())
                == Some(domain)
    }

    fn on_connected(
        &mut self,
        account_id: String,
        email: Option<String>,
        domains: Vec<DomainSummary>,
    ) {
        if self
            .pending_add
            .as_ref()
            .is_some_and(|p| p.id == account_id)
        {
            let pending = self.pending_add.take().expect("checked above");
            let pending_id = pending.id.clone();
            let pending_token = pending.token.clone();
            let fallback_idx = self.accounts.len() + 1;
            let (label, custom_label) = match pending.custom_label.clone() {
                Some(custom) => (custom, true),
                None => (
                    email
                        .clone()
                        .unwrap_or_else(|| token::derive_fallback_label(&domains, fallback_idx)),
                    false,
                ),
            };

            let mut keyring_warning = None;
            let (source, ephemeral_token) = if pending.save_to_keyring {
                match token::save_account_secret(&pending_id, &pending_token) {
                    Ok(()) => (AccountSource::Keyring, None),
                    Err(err) => {
                        keyring_warning = Some(err);
                        (AccountSource::Session, Some(pending_token.clone()))
                    }
                }
            } else {
                (AccountSource::Session, Some(pending_token.clone()))
            };

            let status_message = if domains.is_empty() {
                "No domains in account".to_owned()
            } else {
                format!("Connected ({} domains)", domains.len())
            };

            let mut acc = AccountState {
                id: pending_id.clone(),
                label,
                email,
                custom_label,
                source,
                ephemeral_token,
                connection: ConnectionState::Connected,
                busy_label: None,
                status_message,
                error: keyring_warning,
                domains: BTreeMap::new(),
                active_domain: None,
                view_mode: AccountViewMode::Zones,
                token_manager: TokenManagerState::new(),
            };
            acc.sync_domains(domains);
            let first_domain = acc.active_domain.clone();

            self.accounts.push(acc);
            self.active_account_id = Some(pending_id.clone());
            self.accounts_modal = None;

            if source == AccountSource::Keyring
                && let Err(err) = self.persist_keyring_index()
            {
                let _ = token::delete_account_secret(&pending_id);
                if let Some(acc) = self.account_mut(&pending_id) {
                    acc.source = AccountSource::Session;
                    acc.ephemeral_token = Some(pending_token);
                    acc.error = Some(err);
                }
            } else {
                let mut scrubbed = pending_token;
                token::scrub_secret(&mut scrubbed);
            }

            if let Some(domain) = first_domain {
                self.request_fetch_zone(&pending_id, &domain);
            }
            return;
        }

        let Some(idx) = self.accounts.iter().position(|a| a.id == account_id) else {
            return;
        };

        let mut persist_needed = false;
        let fetch_domain = {
            let acc = &mut self.accounts[idx];
            acc.connection = ConnectionState::Connected;
            acc.busy_label = None;
            acc.error = None;
            acc.sync_domains(domains);

            if email.is_some() && acc.email != email {
                acc.email = email;
                persist_needed = acc.source == AccountSource::Keyring;
            }
            if !acc.custom_label {
                let summaries: Vec<DomainSummary> = acc
                    .domains
                    .values()
                    .map(|d| DomainSummary {
                        name: d.name.clone(),
                        minimum_ttl: d.minimum_ttl,
                    })
                    .collect();
                let detected = acc
                    .email
                    .clone()
                    .unwrap_or_else(|| token::derive_fallback_label(&summaries, idx + 1));
                if acc.label != detected {
                    acc.label = detected;
                    persist_needed = acc.source == AccountSource::Keyring;
                }
            }

            if acc.domains.is_empty() {
                acc.status_message = "No domains in account".to_owned();
                None
            } else {
                acc.status_message = format!("Connected ({} domains)", acc.domains.len());
                acc.active_domain()
                    .filter(|d| d.zone.is_none() && !d.loading)
                    .map(|d| d.name.clone())
            }
        };

        if persist_needed {
            let _ = self.persist_keyring_index();
        }
        if let Some(domain) = fetch_domain {
            self.request_fetch_zone(&account_id, &domain);
        }
    }
}
