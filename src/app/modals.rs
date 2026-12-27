use eframe::egui;
use uuid::Uuid;

use crate::backend::BackendCommand;
use crate::ui::accounts_modal::{AccountListItem, AccountsModalAction, render_accounts_modal};
use crate::ui::editor_modal::{EditorOutcome, render_editor_modal};
use crate::ui::modals::{
    ReviewModalAction, ZoneInfoAction, render_about_modal, render_review_modal,
    render_zone_info_modal,
};
use crate::ui::token_modals::{
    CreateTokenAction, render_create_token_modal, render_created_secret_modal,
};
use crate::ui::zonefile_modal::{
    ImportOutcome, render_export_zone_modal, render_import_zone_modal,
};
use crate::zonefile::apply_import;

use super::DesecApp;

#[derive(Debug, Clone)]
pub(super) enum ConfirmDiscard {
    RefreshDomain {
        account_id: String,
        domain: String,
    },
    RemoveAccount(String),
    DeleteToken {
        account_id: String,
        token_id: Uuid,
        token_name: String,
    },
    CloseApp,
}

impl DesecApp {
    pub(super) fn render_modals(&mut self, ctx: &egui::Context) {
        if let Some(mut modal) = self.accounts_modal.take() {
            let items: Vec<AccountListItem> = self
                .accounts
                .iter()
                .map(|acc| AccountListItem {
                    id: acc.id.clone(),
                    label: acc.label.clone(),
                    source: acc.source,
                    active: self.active_account_id.as_deref() == Some(acc.id.as_str()),
                    status_tag: acc.connection.tag(),
                    pending_changes: acc.pending_changes(),
                })
                .collect();

            match render_accounts_modal(ctx, &mut modal, &items, self.confirm_discard.is_some()) {
                AccountsModalAction::None => {
                    self.accounts_modal = Some(modal);
                }
                AccountsModalAction::Login { email, password } => {
                    self.accounts_modal = Some(modal);
                    self.start_login(email, password);
                }
                AccountsModalAction::VerifyTotp {
                    account_id,
                    device_id,
                    code,
                } => {
                    self.accounts_modal = Some(modal);
                    self.submit_totp(account_id, device_id, code);
                }
                AccountsModalAction::CancelTotp { account_id } => {
                    self.accounts_modal = Some(modal);
                    self.cancel_totp(account_id);
                }
                AccountsModalAction::AddToken(token) => {
                    self.accounts_modal = Some(modal);
                    self.start_add_account(token);
                }
                AccountsModalAction::SwitchAccount(id) => {
                    self.activate_account(&id);
                }
                AccountsModalAction::RemoveAccount(id) => {
                    self.accounts_modal = Some(modal);
                    self.request_remove_account(id);
                }
                AccountsModalAction::Close => {}
            }
        }

        if self.confirm_discard.is_none()
            && let Some(mut modal) = self.editor_modal.take()
            && let Some(acc) = self.active_account_mut()
            && let Some(dom) = acc.active_domain_mut()
            && let Some(zone) = dom.zone.as_mut()
        {
            match render_editor_modal(ctx, &mut modal, zone) {
                EditorOutcome::KeepOpen => {
                    self.editor_modal = Some(modal);
                }
                EditorOutcome::Saved { old_key, new_key } => {
                    if let Some(old) = old_key
                        && old != new_key
                        && dom.selected_keys.remove(&old)
                    {
                        dom.selected_keys.insert(new_key);
                    }
                }
                EditorOutcome::Cancelled => {}
            }
        }

        if self.confirm_discard.is_none()
            && let Some(mut modal) = self.export_modal.take()
            && let Some(acc) = self.active_account()
            && let Some(dom) = acc.active_domain()
            && let Some(zone) = dom.zone.as_ref()
            && !render_export_zone_modal(ctx, &mut modal, zone)
        {
            self.export_modal = Some(modal);
        }

        if self.confirm_discard.is_none()
            && let Some(mut modal) = self.import_modal.take()
            && let Some(acc) = self.active_account_mut()
            && let Some(dom) = acc.active_domain_mut()
            && let Some(zone) = dom.zone.as_mut()
        {
            match render_import_zone_modal(ctx, &mut modal, zone) {
                ImportOutcome::KeepOpen => {
                    self.import_modal = Some(modal);
                }
                ImportOutcome::Apply(parsed, mode) => {
                    apply_import(zone, &parsed, mode);
                    dom.selected_keys.clear();
                }
                ImportOutcome::Cancelled => {}
            }
        }

        if self.confirm_discard.is_none() && self.show_review_modal {
            let apply_request = if let Some(acc) = self.active_account()
                && let Some(dom) = acc.active_domain()
                && let Some(zone) = &dom.zone
            {
                match render_review_modal(ctx, zone, dom.loading) {
                    ReviewModalAction::None => None,
                    ReviewModalAction::Execute(ops) => Some(Ok((
                        acc.id.clone(),
                        zone.domain.clone(),
                        zone.minimum_ttl,
                        ops,
                    ))),
                    ReviewModalAction::Cancel => Some(Err(())),
                }
            } else {
                Some(Err(()))
            };

            match apply_request {
                Some(Ok((account_id, domain, minimum_ttl, ops))) => {
                    if let Some(acc) = self.account_mut(&account_id)
                        && let Some(dom) = acc.domains.get_mut(&domain)
                    {
                        dom.loading = true;
                        dom.busy_label = Some(format!("Applying ({})...", ops.len()));
                        dom.error = None;
                    }
                    self.backend.send(BackendCommand::ApplyChanges {
                        account_id,
                        domain,
                        minimum_ttl,
                        ops,
                    });
                }
                Some(Err(())) => {
                    self.show_review_modal = false;
                }
                None => {}
            }
        }

        if let Some(pending) = self.confirm_discard.clone() {
            let mut confirm = false;
            let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape));

            let (title, message, confirm_label) = match &pending {
                ConfirmDiscard::RefreshDomain { domain, .. } => (
                    "Discard Local Changes?",
                    format!("Unapplied changes in {domain} will be lost."),
                    "Discard",
                ),
                ConfirmDiscard::RemoveAccount(id) => {
                    let label = self
                        .accounts
                        .iter()
                        .find(|a| &a.id == id)
                        .map_or("this account", |a| a.label.as_str());
                    (
                        "Discard Local Changes?",
                        format!("Unapplied changes in {label} will be lost."),
                        "Discard",
                    )
                }
                ConfirmDiscard::DeleteToken { token_name, .. } => (
                    "Delete API Token?",
                    format!(
                        "Permanently delete token '{token_name}' on deSEC? Any client using this token will lose access immediately."
                    ),
                    "Delete Token",
                ),
                ConfirmDiscard::CloseApp => {
                    let (changes, domains) = self.total_pending_changes();
                    (
                        "Discard Local Changes?",
                        format!(
                            "{changes} unapplied change(s) in {domains} domain(s) will be lost."
                        ),
                        "Discard & Quit",
                    )
                }
            };

            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .default_width(340.0)
                .show(ctx, |ui| {
                    ui.label(message);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button(confirm_label).clicked() {
                            confirm = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });

            if confirm {
                self.confirm_discard = None;
                match pending {
                    ConfirmDiscard::RefreshDomain { account_id, domain } => {
                        self.request_fetch_zone(&account_id, &domain);
                    }
                    ConfirmDiscard::RemoveAccount(account_id) => {
                        self.remove_account_now(&account_id);
                    }
                    ConfirmDiscard::DeleteToken {
                        account_id,
                        token_id,
                        ..
                    } => {
                        self.backend.send(BackendCommand::DeleteToken {
                            account_id,
                            token_id,
                        });
                    }
                    ConfirmDiscard::CloseApp => {
                        self.allowed_to_close = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            } else if cancel {
                self.confirm_discard = None;
            }
        }

        if self.confirm_discard.is_none()
            && let Some(mut modal) = self.create_token_modal.take()
        {
            match render_create_token_modal(ctx, &mut modal) {
                CreateTokenAction::None => {
                    self.create_token_modal = Some(modal);
                }
                CreateTokenAction::Create(update) => {
                    modal.creating = true;
                    self.create_token_modal = Some(modal);
                    if let Some(account_id) = self.active_account_id.clone() {
                        if let Some(acc) = self.account_mut(&account_id) {
                            acc.token_manager.creating = true;
                        }
                        self.backend
                            .send(BackendCommand::CreateToken { account_id, update });
                    }
                }
                CreateTokenAction::Cancel => {}
            }
        }

        if self.confirm_discard.is_none()
            && let Some(mut modal) = self.created_secret_modal.take()
            && !render_created_secret_modal(ctx, &mut modal)
        {
            self.created_secret_modal = Some(modal);
        }

        if self.confirm_discard.is_none() && self.show_zone_info_modal {
            let mut refresh_target: Option<(String, String)> = None;
            let mut close_modal = false;

            if let Some(acc) = self.active_account()
                && let Some(dom) = acc.active_domain()
            {
                match render_zone_info_modal(ctx, dom) {
                    ZoneInfoAction::None => {}
                    ZoneInfoAction::Refresh => {
                        refresh_target = Some((acc.id.clone(), dom.name.clone()));
                    }
                    ZoneInfoAction::Close => {
                        close_modal = true;
                    }
                }
            } else {
                close_modal = true;
            }

            if close_modal {
                self.show_zone_info_modal = false;
            } else if let Some((acc_id, domain)) = refresh_target {
                self.request_fetch_domain_details(&acc_id, &domain);
            }
        }

        if self.confirm_discard.is_none() && self.show_about_modal && render_about_modal(ctx) {
            self.show_about_modal = false;
        }
    }
}
