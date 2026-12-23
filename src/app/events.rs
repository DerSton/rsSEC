use crate::backend::BackendEvent;
use crate::model::DomainSummary;
use crate::state::{AccountState, ConnectionState, TokenEntry};
use crate::token;
use crate::token_model::TokenPolicyState;
use crate::ui::accounts_modal::TotpChallenge;
use crate::ui::token_modals::CreatedTokenSecretModal;

use super::DesecApp;

impl DesecApp {
    pub(super) fn handle_backend_events(&mut self) {
        while let Some(event) = self.backend.try_recv() {
            match event {
                BackendEvent::TotpRequired {
                    account_id,
                    email,
                    devices,
                } => {
                    if let Some(modal) = &mut self.accounts_modal {
                        modal.connecting = false;
                        modal.error = None;
                        modal.totp = Some(TotpChallenge {
                            account_id,
                            email,
                            devices,
                            selected_idx: 0,
                            code_input: String::new(),
                            request_focus: true,
                        });
                    }
                }

                BackendEvent::TotpError {
                    account_id,
                    message,
                } => {
                    if let Some(modal) = &mut self.accounts_modal
                        && modal.totp.as_ref().is_some_and(|t| t.account_id == account_id)
                    {
                        modal.connecting = false;
                        modal.error = Some(message);
                        if let Some(totp) = &mut modal.totp {
                            token::scrub_secret(&mut totp.code_input);
                            totp.request_focus = true;
                        }
                    }
                }

                BackendEvent::SessionExpired { account_id } => {
                    let is_active = self.active_account_id.as_deref() == Some(account_id.as_str());
                    if let Some(acc) = self.account_mut(&account_id) {
                        acc.connection = ConnectionState::Failed;
                        acc.busy_label = None;
                        acc.status_message = "Session expired".to_owned();
                        acc.error = Some("Session expired. Please log in again.".to_owned());
                        for dom in acc.domains.values_mut() {
                            dom.loading = false;
                            dom.busy_label = None;
                        }
                        acc.token_manager.loading = false;
                        acc.token_manager.creating = false;
                    }
                    if is_active {
                        self.show_review_modal = false;
                    }
                }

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
            let pending_source = pending.source;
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

            let status_message = if domains.is_empty() {
                "No domains in account".to_owned()
            } else {
                format!("Connected ({} domains)", domains.len())
            };

            let mut acc = AccountState::new_session(
                pending_id.clone(),
                label,
                email,
                custom_label,
                pending_source,
                pending_token,
                status_message,
            );
            acc.sync_domains(domains);
            let first_domain = acc.active_domain.clone();

            self.accounts.push(acc);
            self.active_account_id = Some(pending_id.clone());
            self.accounts_modal = None;

            if let Some(domain) = first_domain {
                self.request_fetch_zone(&pending_id, &domain);
            }
            return;
        }

        let Some(idx) = self.accounts.iter().position(|a| a.id == account_id) else {
            return;
        };

        let fetch_domain = {
            let acc = &mut self.accounts[idx];
            acc.connection = ConnectionState::Connected;
            acc.busy_label = None;
            acc.error = None;
            acc.sync_domains(domains);

            if email.is_some() && acc.email != email {
                acc.email = email;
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

        if let Some(domain) = fetch_domain {
            self.request_fetch_zone(&account_id, &domain);
        }
    }
}
