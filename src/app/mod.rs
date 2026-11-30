mod bars;
mod events;
mod modals;

use std::collections::BTreeSet;

use eframe::egui;
use uuid::Uuid;

use crate::backend::{BackendCommand, BackendHandle};
use crate::model::{RrsetKey, ZoneRow};
use crate::state::{AccountState, AccountViewMode, ConnectionState};
use crate::token::{self, AccountSource, StoredAccount, StoredAccounts};
use crate::ui::accounts_modal::AccountsModal;
use crate::ui::editor_modal::RecordEditorModal;
use crate::ui::token_modals::{CreateTokenModal, CreatedTokenSecretModal};
use crate::ui::tokens_view::render_tokens_view;
use crate::ui::zone_table::{render_bulk_bar, render_filter_bar, render_zone_table};

use self::modals::ConfirmDiscard;

struct PendingAddAccount {
    id: String,
    token: String,
    custom_label: Option<String>,
    save_to_keyring: bool,
}

impl Drop for PendingAddAccount {
    fn drop(&mut self) {
        token::scrub_secret(&mut self.token);
    }
}

pub struct DesecApp {
    backend: BackendHandle,
    accounts: Vec<AccountState>,
    active_account_id: Option<String>,
    pending_add: Option<PendingAddAccount>,
    keyring_unloaded: bool,

    accounts_modal: Option<AccountsModal>,
    editor_modal: Option<RecordEditorModal>,
    create_token_modal: Option<CreateTokenModal>,
    created_secret_modal: Option<CreatedTokenSecretModal>,
    show_review_modal: bool,
    show_about_modal: bool,
    confirm_discard: Option<ConfirmDiscard>,
    allowed_to_close: bool,
}

impl DesecApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // Work around an integer underflow in egui/epaint 0.37.0's IME preedit underline renderer.
        cc.egui_ctx.all_styles_mut(|style| {
            style.visuals.ime_composition.legacy_visuals = true;
        });

        let backend = BackendHandle::spawn(cc.egui_ctx.clone());
        let (stored, keyring_err, keyring_unloaded) = match token::load_accounts() {
            Ok(store) => (store, None, false),
            Err(err) => (StoredAccounts::default(), Some(err), true),
        };
        let initial_active = stored.resolved_active_id().map(str::to_owned);

        let mut accounts: Vec<AccountState> = stored
            .accounts
            .into_iter()
            .map(AccountState::from_stored)
            .collect();

        if let Some(env_token) = token::load_env_token() {
            let matches_active = initial_active.as_deref().is_some_and(|id| {
                token::load_account_secret(id).ok().flatten().as_deref() == Some(env_token.as_str())
            });
            if !matches_active {
                accounts.push(AccountState::from_env(env_token));
            }
        }

        let active_account_id = initial_active.or_else(|| accounts.first().map(|a| a.id.clone()));
        let mut accounts_modal = accounts.is_empty().then(AccountsModal::new);
        if let Some(err) = keyring_err {
            if let Some(modal) = &mut accounts_modal {
                modal.error = Some(err);
            } else if let Some(first) = accounts.first_mut() {
                first.error = Some(err);
            }
        }

        let mut app = Self {
            backend,
            accounts,
            active_account_id: active_account_id.clone(),
            pending_add: None,
            keyring_unloaded,
            accounts_modal,
            editor_modal: None,
            create_token_modal: None,
            created_secret_modal: None,
            show_review_modal: false,
            show_about_modal: false,
            confirm_discard: None,
            allowed_to_close: false,
        };

        if let Some(id) = active_account_id {
            app.connect_account(&id);
        }

        app
    }

    fn has_open_modal(&self) -> bool {
        self.accounts_modal.is_some()
            || self.editor_modal.is_some()
            || self.create_token_modal.is_some()
            || self.created_secret_modal.is_some()
            || self.show_review_modal
            || self.show_about_modal
            || self.confirm_discard.is_some()
    }

    fn active_account(&self) -> Option<&AccountState> {
        let id = self.active_account_id.as_deref()?;
        self.accounts.iter().find(|a| a.id == id)
    }

    fn active_account_mut(&mut self) -> Option<&mut AccountState> {
        let id = self.active_account_id.as_deref()?;
        self.accounts.iter_mut().find(|a| a.id == id)
    }

    fn account_mut(&mut self, id: &str) -> Option<&mut AccountState> {
        self.accounts.iter_mut().find(|a| a.id == id)
    }

    fn is_active_view_blocked(&self) -> bool {
        self.has_open_modal()
            || self
                .active_account()
                .is_some_and(AccountState::is_active_busy)
    }

    fn total_pending_changes(&self) -> (usize, usize) {
        let changes: usize = self
            .accounts
            .iter()
            .map(AccountState::pending_changes)
            .sum();
        let domains: usize = self
            .accounts
            .iter()
            .map(AccountState::dirty_domain_count)
            .sum();
        (changes, domains)
    }

    fn persist_keyring_index(&mut self) -> Result<(), String> {
        if self.keyring_unloaded {
            let existing = token::load_accounts()?;
            for stored in existing.accounts {
                if !self.accounts.iter().any(|a| a.id == stored.id) {
                    self.accounts.push(AccountState::from_stored(stored));
                }
            }
            self.keyring_unloaded = false;
        }

        let accounts: Vec<StoredAccount> = self
            .accounts
            .iter()
            .filter(|a| a.source == AccountSource::Keyring)
            .map(|a| StoredAccount {
                id: a.id.clone(),
                label: a.label.clone(),
                email: a.email.clone(),
                custom_label: a.custom_label,
            })
            .collect();

        let active_id = self
            .active_account_id
            .as_ref()
            .filter(|id| accounts.iter().any(|a| &a.id == *id))
            .cloned();

        token::save_accounts(&StoredAccounts {
            active_id,
            accounts,
        })
    }

    fn activate_account(&mut self, id: &str) {
        if !self.accounts.iter().any(|a| a.id == id) {
            return;
        }
        self.active_account_id = Some(id.to_owned());
        let _ = self.persist_keyring_index();

        let needs_connect = self.accounts.iter().any(|a| {
            a.id == id
                && matches!(
                    a.connection,
                    ConnectionState::Idle | ConnectionState::Failed
                )
        });
        if needs_connect {
            self.connect_account(id);
        }
    }

    fn connect_account(&mut self, id: &str) {
        let Some(acc) = self.account_mut(id) else {
            return;
        };

        let secret = match acc.source {
            AccountSource::Keyring => match token::load_account_secret(id) {
                Ok(Some(secret)) => secret,
                Ok(None) => {
                    acc.connection = ConnectionState::Failed;
                    acc.error =
                        Some("Saved token missing from keyring. Re-add this account.".to_owned());
                    acc.status_message = "Missing keyring token".to_owned();
                    return;
                }
                Err(err) => {
                    acc.connection = ConnectionState::Failed;
                    acc.error = Some(err);
                    acc.status_message = "Keyring error".to_owned();
                    return;
                }
            },
            AccountSource::Session | AccountSource::Env => match &acc.ephemeral_token {
                Some(secret) => secret.clone(),
                None => {
                    acc.connection = ConnectionState::Failed;
                    acc.error = Some("Session token unavailable.".to_owned());
                    return;
                }
            },
        };

        acc.connection = ConnectionState::Connecting;
        acc.busy_label = Some("Connecting...".to_owned());
        acc.status_message = format!("Connecting ({})...", acc.source.label());
        acc.error = None;

        self.backend.send(BackendCommand::Connect {
            account_id: id.to_owned(),
            token: secret,
        });
    }

    fn find_existing_account_for_token(&self, candidate: &str) -> Option<String> {
        for acc in &self.accounts {
            if acc.ephemeral_token.as_deref() == Some(candidate) {
                return Some(acc.id.clone());
            }
            if acc.source == AccountSource::Keyring
                && token::load_account_secret(&acc.id)
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some(candidate)
            {
                return Some(acc.id.clone());
            }
        }
        None
    }

    fn start_add_account(
        &mut self,
        mut token_val: String,
        custom_label: Option<String>,
        save_to_keyring: bool,
    ) {
        if let Some(existing_id) = self.find_existing_account_for_token(&token_val) {
            token::scrub_secret(&mut token_val);
            self.accounts_modal = None;
            self.activate_account(&existing_id);
            if let Some(acc) = self.account_mut(&existing_id) {
                acc.status_message = "Already added — switched to existing account".to_owned();
            }
            return;
        }

        let existing_ids: Vec<&str> = self.accounts.iter().map(|a| a.id.as_str()).collect();
        let account_id = token::generate_account_id(&existing_ids);
        self.pending_add = Some(PendingAddAccount {
            id: account_id.clone(),
            token: token_val.clone(),
            custom_label,
            save_to_keyring,
        });

        if let Some(modal) = &mut self.accounts_modal {
            modal.connecting = true;
            modal.error = None;
        }

        self.backend.send(BackendCommand::Connect {
            account_id,
            token: token_val,
        });
    }

    fn select_domain(&mut self, account_id: &str, domain: String) {
        let should_fetch = {
            let Some(acc) = self.account_mut(account_id) else {
                return;
            };
            let Some(dom) = acc.domains.get(&domain) else {
                return;
            };
            let needs_fetch = dom.zone.is_none() && !dom.loading;
            acc.active_domain = Some(domain.clone());
            needs_fetch
        };

        if should_fetch {
            self.request_fetch_zone(account_id, &domain);
        }
    }

    fn request_fetch_zone(&mut self, account_id: &str, domain: &str) {
        let Some(acc) = self.account_mut(account_id) else {
            return;
        };
        let Some(dom) = acc.domains.get_mut(domain) else {
            return;
        };
        let minimum_ttl = dom.minimum_ttl;
        dom.loading = true;
        dom.busy_label = Some(format!("Loading {domain}..."));
        dom.status_message = format!("Fetching {domain}...");
        dom.error = None;

        self.backend.send(BackendCommand::FetchZone {
            account_id: account_id.to_owned(),
            domain: domain.to_owned(),
            minimum_ttl,
        });
    }

    fn request_fetch_tokens(&mut self, account_id: &str) {
        let Some(acc) = self.account_mut(account_id) else {
            return;
        };
        if !acc.is_connected() || acc.token_manager.loading {
            return;
        }
        acc.token_manager.loading = true;
        acc.token_manager.permission_denied = false;
        acc.token_manager.error = None;
        self.backend.send(BackendCommand::FetchTokens {
            account_id: account_id.to_owned(),
        });
    }

    fn request_fetch_token_policies(&mut self, account_id: &str, token_id: Uuid) {
        let Some(acc) = self.account_mut(account_id) else {
            return;
        };
        let Some(entry) = acc.token_manager.entry_mut(token_id) else {
            return;
        };
        if entry.loading_policies {
            return;
        }
        entry.loading_policies = true;
        entry.error = None;
        self.backend.send(BackendCommand::FetchTokenPolicies {
            account_id: account_id.to_owned(),
            token_id,
        });
    }

    fn request_save_token(&mut self, account_id: &str, token_id: Uuid) {
        let Some(acc) = self.account_mut(account_id) else {
            return;
        };
        let Some(entry) = acc.token_manager.entry_mut(token_id) else {
            return;
        };

        let token_update = match entry.draft.build_patch(&entry.remote) {
            Ok(upd) => upd,
            Err(err) => {
                entry.error = Some(err);
                return;
            }
        };

        let policy_ops = match &entry.policies {
            Some(pol) => match pol.build_api_ops(entry.draft.auto_policy) {
                Ok(ops) => ops,
                Err(err) => {
                    entry.error = Some(err);
                    return;
                }
            },
            None => Vec::new(),
        };

        if token_update.is_none() && policy_ops.is_empty() {
            entry.error = None;
            return;
        }

        // Enabling auto_policy requires the restrictive default policy to exist first.
        let policies_first = entry.draft.auto_policy && !entry.remote.auto_policy;

        entry.saving = true;
        entry.error = None;
        self.backend.send(BackendCommand::SaveTokenAndPolicies {
            account_id: account_id.to_owned(),
            token_id,
            token_update,
            policy_ops,
            policies_first,
        });
    }

    fn request_refresh_active(&mut self, account_id: &str) {
        let active_dom = self
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .and_then(|a| a.active_domain().map(|d| (d.name.clone(), d.is_dirty())));

        match active_dom {
            Some((domain, true)) => {
                self.confirm_discard = Some(ConfirmDiscard::RefreshDomain {
                    account_id: account_id.to_owned(),
                    domain,
                });
            }
            Some((domain, false)) => {
                self.request_fetch_zone(account_id, &domain);
            }
            None => {
                if let Some(acc) = self.account_mut(account_id)
                    && acc.is_connected()
                {
                    acc.busy_label = Some("Loading domains...".to_owned());
                    acc.error = None;
                    self.backend.send(BackendCommand::FetchDomains {
                        account_id: account_id.to_owned(),
                    });
                }
            }
        }
    }

    fn request_remove_account(&mut self, account_id: String) {
        let dirty = self
            .accounts
            .iter()
            .any(|a| a.id == account_id && a.is_dirty());
        if dirty {
            self.confirm_discard = Some(ConfirmDiscard::RemoveAccount(account_id));
        } else {
            self.remove_account_now(&account_id);
        }
    }

    fn remove_account_now(&mut self, account_id: &str) {
        let Some(pos) = self.accounts.iter().position(|a| a.id == account_id) else {
            return;
        };
        let removed = self.accounts.remove(pos);

        self.backend.send(BackendCommand::Disconnect {
            account_id: removed.id.clone(),
        });

        let mut keyring_err = None;
        if removed.source == AccountSource::Keyring {
            if let Err(err) = token::delete_account_secret(&removed.id) {
                keyring_err = Some(err);
            }
            if let Err(err) = self.persist_keyring_index() {
                keyring_err = keyring_err.or(Some(err));
            }
        }

        if self.active_account_id.as_deref() == Some(account_id) {
            let next_id = self
                .accounts
                .get(pos)
                .or_else(|| pos.checked_sub(1).and_then(|p| self.accounts.get(p)))
                .map(|a| a.id.clone());

            self.active_account_id = next_id.clone();
            self.editor_modal = None;
            self.show_review_modal = false;

            if let Some(next_id) = next_id {
                self.activate_account(&next_id);
            } else {
                self.accounts_modal = Some(AccountsModal::new());
            }
        }

        if let Some(err) = keyring_err {
            if let Some(modal) = &mut self.accounts_modal {
                modal.error = Some(err);
            } else if let Some(acc) = self.active_account_mut() {
                acc.error = Some(err);
            }
        }
    }

    fn rename_account(&mut self, account_id: &str, new_label: String) {
        let is_keyring = if let Some(acc) = self.account_mut(account_id) {
            acc.label = new_label;
            acc.custom_label = true;
            acc.source == AccountSource::Keyring
        } else {
            return;
        };

        if is_keyring && let Err(err) = self.persist_keyring_index() {
            if let Some(modal) = &mut self.accounts_modal {
                modal.error = Some(err);
            } else if let Some(acc) = self.active_account_mut() {
                acc.error = Some(err);
            }
        }
    }

    fn render_main_view(&mut self, ui: &mut egui::Ui) {
        let blocked = self.is_active_view_blocked();
        let mut open_editor: Option<RecordEditorModal> = None;
        let mut retry_account_id: Option<String> = None;
        let mut retry_domain: Option<(String, String)> = None;
        let mut tokens_action: Option<(String, crate::ui::tokens_view::TokensViewAction)> = None;

        egui::CentralPanel::default().show(ui, |ui| {
            let Some(acc) = self.active_account_mut() else {
                ui.centered_and_justified(|ui| {
                    ui.label("No active account.");
                });
                return;
            };

            if !acc.is_connected() {
                ui.centered_and_justified(|ui| {
                    if acc.connection == ConnectionState::Failed {
                        ui.vertical_centered(|ui| {
                            ui.label("Failed to connect this account.");
                            ui.add_space(6.0);
                            if ui.button("Retry").clicked() {
                                retry_account_id = Some(acc.id.clone());
                            }
                        });
                    } else if acc.is_account_busy() {
                        ui.label("Connecting...");
                    } else {
                        ui.label("No active session.");
                    }
                });
                return;
            }

            let acc_id = acc.id.clone();

            if acc.view_mode == AccountViewMode::Tokens {
                let account_domains: Vec<String> = acc.domains.keys().cloned().collect();
                let act = render_tokens_view(ui, &mut acc.token_manager, &account_domains, blocked);
                tokens_action = Some((acc_id, act));
                return;
            }

            let Some(dom) = acc.active_domain_mut() else {
                ui.centered_and_justified(|ui| {
                    ui.label("No zone selected.");
                });
                return;
            };

            let Some((available_types, default_ttl, all_rows)) = dom.zone.as_ref().map(|z| {
                (
                    z.available_record_types(),
                    z.minimum_ttl.max(3600),
                    z.rows(),
                )
            }) else {
                ui.centered_and_justified(|ui| {
                    if dom.loading {
                        ui.label("Loading...");
                    } else if dom.error.is_some() {
                        ui.vertical_centered(|ui| {
                            ui.label(format!("Failed to load {}.", dom.name));
                            ui.add_space(6.0);
                            if ui.button("Retry").clicked() {
                                retry_domain = Some((acc_id, dom.name.clone()));
                            }
                        });
                    } else {
                        ui.label("No zone loaded.");
                    }
                });
                return;
            };

            let valid_keys: BTreeSet<RrsetKey> = all_rows.iter().map(|r| r.key.clone()).collect();
            dom.selected_keys.retain(|k| valid_keys.contains(k));

            if let Some(new_modal) =
                render_filter_bar(ui, dom, &available_types, default_ttl, blocked)
            {
                open_editor = Some(new_modal);
            }

            if !dom.selected_keys.is_empty() {
                ui.separator();
                render_bulk_bar(ui, dom, blocked);
            }

            ui.separator();

            let query_lower = dom.search_query.trim().to_ascii_lowercase();
            let rows: Vec<ZoneRow> = all_rows
                .into_iter()
                .filter(|row| row.matches_filter(&query_lower, &dom.type_filter, dom.changes_only))
                .collect();

            if rows.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label("No records.");
                });
                return;
            }

            let actions = render_zone_table(ui, &rows, &mut dom.selected_keys, blocked);

            if let Some(row) = actions.edit_row {
                open_editor = Some(RecordEditorModal::from_row(&row));
            }
            if let Some(key) = actions.delete_key
                && let Some(zone) = &mut dom.zone
            {
                zone.delete_local(&key);
            }
            if let Some(key) = actions.revert_key
                && let Some(zone) = &mut dom.zone
            {
                zone.revert_key(&key);
            }
        });

        if let Some(modal) = open_editor {
            self.editor_modal = Some(modal);
        }
        if let Some(id) = retry_account_id {
            self.connect_account(&id);
        }
        if let Some((acc_id, domain)) = retry_domain {
            self.request_fetch_zone(&acc_id, &domain);
        }
        if let Some((acc_id, act)) = tokens_action
            && act.retry_fetch
        {
            self.request_fetch_tokens(&acc_id);
        }
    }
}

impl eframe::App for DesecApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_backend_events();

        if ctx.input(|i| i.viewport().close_requested())
            && !self.allowed_to_close
            && self.total_pending_changes().0 > 0
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_discard = Some(ConfirmDiscard::CloseApp);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_account_tabs(ui);
        self.render_top_bar(ui);
        self.render_bottom_bar(ui);
        self.render_main_view(ui);

        let ctx = ui.ctx().clone();
        self.render_modals(&ctx);
    }
}
