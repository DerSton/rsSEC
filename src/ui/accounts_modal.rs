use eframe::egui::{self, RichText};

use crate::backend::TotpDevice;
use crate::token::{AccountSource, scrub_secret};
use crate::ui::theme::{color_deleted, color_modified};

#[derive(Debug, Clone)]
pub struct AccountListItem {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub source: AccountSource,
    pub active: bool,
    pub status_tag: &'static str,
    pub failed: bool,
    pub pending_changes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMode {
    #[default]
    Login,
    Token,
}

#[derive(Debug, Clone)]
pub struct TotpChallenge {
    pub account_id: String,
    pub email: String,
    pub devices: Vec<TotpDevice>,
    pub selected_idx: usize,
    pub code_input: String,
    pub request_focus: bool,
}

impl TotpChallenge {
    pub fn selected_device(&self) -> Option<&TotpDevice> {
        self.devices
            .get(self.selected_idx)
            .or_else(|| self.devices.first())
    }
}

impl Drop for TotpChallenge {
    fn drop(&mut self) {
        scrub_secret(&mut self.code_input);
    }
}

#[derive(Debug, Clone)]
pub struct AccountsModal {
    pub mode: AuthMode,
    pub email_input: String,
    pub password_input: String,
    pub token_input: String,
    pub label_input: String,
    pub totp: Option<TotpChallenge>,
    pub connecting: bool,
    pub error: Option<String>,
    editing: Option<(String, String)>,
    request_initial_focus: bool,
}

impl AccountsModal {
    pub fn new() -> Self {
        Self {
            mode: AuthMode::Login,
            email_input: String::new(),
            password_input: String::new(),
            token_input: String::new(),
            label_input: String::new(),
            totp: None,
            connecting: false,
            error: None,
            editing: None,
            request_initial_focus: true,
        }
    }

    pub fn with_email(email: String) -> Self {
        let mut modal = Self::new();
        modal.email_input = email;
        modal
    }
}

impl Drop for AccountsModal {
    fn drop(&mut self) {
        scrub_secret(&mut self.password_input);
        scrub_secret(&mut self.token_input);
    }
}

pub enum AccountsModalAction {
    None,
    Login {
        email: String,
        password: String,
    },
    VerifyTotp {
        account_id: String,
        device_id: String,
        code: String,
    },
    CancelTotp {
        account_id: String,
    },
    AddToken {
        token: String,
        custom_label: Option<String>,
    },
    SwitchAccount(String),
    ReconnectAccount(String),
    RenameAccount {
        account_id: String,
        new_label: String,
    },
    RemoveAccount(String),
    Close,
}

pub fn render_accounts_modal(
    ctx: &egui::Context,
    modal: &mut AccountsModal,
    accounts: &[AccountListItem],
    blocked: bool,
) -> AccountsModalAction {
    let busy = modal.connecting || blocked;
    let can_close = !accounts.is_empty() && !busy && modal.totp.is_none();

    if !busy && modal.editing.is_none() && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        if let Some(totp) = &modal.totp {
            return AccountsModalAction::CancelTotp {
                account_id: totp.account_id.clone(),
            };
        }
        if can_close {
            return AccountsModalAction::Close;
        }
    }

    let mut action = AccountsModalAction::None;
    let title = if modal.totp.is_some() {
        "Two-Factor Authentication"
    } else if accounts.is_empty() {
        "Sign in to deSEC"
    } else {
        "Accounts"
    };

    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(400.0)
        .show(ctx, |ui| {
            ui.set_min_width(380.0);

            if modal.totp.is_some() {
                render_totp_step(ui, modal, busy, &mut action);
            } else {
                render_auth_form(ui, modal, accounts.is_empty(), can_close, busy, &mut action);
            }

            if modal.connecting {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    let text = if modal.totp.is_some() {
                        "Verifying..."
                    } else if modal.mode == AuthMode::Login {
                        "Signing in..."
                    } else {
                        "Connecting..."
                    };
                    ui.label(text);
                });
            } else if let Some(err) = &modal.error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(color_deleted(ui)));
            }

            if modal.totp.is_none() && !accounts.is_empty() {
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(2.0);

                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!blocked, |ui| {
                            for item in accounts {
                                render_account_row(ui, modal, item, &mut action);
                                ui.add_space(2.0);
                            }
                        });
                    });
            }
        });

    action
}

fn render_auth_form(
    ui: &mut egui::Ui,
    modal: &mut AccountsModal,
    is_empty: bool,
    can_close: bool,
    busy: bool,
    action: &mut AccountsModalAction,
) {
    ui.add_enabled_ui(!busy, |ui| {
        ui.horizontal(|ui| {
            if ui
                .selectable_label(modal.mode == AuthMode::Login, "Login")
                .clicked()
                && modal.mode != AuthMode::Login
            {
                modal.mode = AuthMode::Login;
                modal.error = None;
                modal.request_initial_focus = true;
            }
            if ui
                .selectable_label(modal.mode == AuthMode::Token, "API Token")
                .clicked()
                && modal.mode != AuthMode::Token
            {
                modal.mode = AuthMode::Token;
                modal.error = None;
                modal.request_initial_focus = true;
            }
        });
        ui.add_space(6.0);

        match modal.mode {
            AuthMode::Login => {
                let email_resp = ui.add(
                    egui::TextEdit::singleline(&mut modal.email_input)
                        .hint_text("Email")
                        .desired_width(f32::INFINITY),
                );
                let password_resp = ui.add(
                    egui::TextEdit::singleline(&mut modal.password_input)
                        .password(true)
                        .hint_text("Password")
                        .desired_width(f32::INFINITY),
                );

                if modal.request_initial_focus {
                    if modal.email_input.trim().is_empty() {
                        email_resp.request_focus();
                    } else {
                        password_resp.request_focus();
                    }
                    modal.request_initial_focus = false;
                }

                let enter_pressed = (email_resp.lost_focus() || password_resp.lost_focus())
                    && ui.input(|i| i.key_pressed(egui::Key::Enter));

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Session is kept in memory only").small().weak());

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if can_close && ui.button("Close").clicked() {
                            *action = AccountsModalAction::Close;
                        }

                        let can_submit = !modal.email_input.trim().is_empty()
                            && !modal.password_input.is_empty();
                        if ui
                            .add_enabled(can_submit, egui::Button::new("Log in"))
                            .clicked()
                            || (enter_pressed && can_submit)
                        {
                            let email = modal.email_input.trim().to_owned();
                            let password = std::mem::take(&mut modal.password_input);
                            *action = AccountsModalAction::Login { email, password };
                        }
                    });
                });
            }
            AuthMode::Token => {
                let token_resp = ui.add(
                    egui::TextEdit::singleline(&mut modal.token_input)
                        .password(true)
                        .hint_text("Paste deSEC API token")
                        .desired_width(f32::INFINITY),
                );
                let label_resp = ui.add(
                    egui::TextEdit::singleline(&mut modal.label_input)
                        .hint_text("Label (optional, auto-detected)")
                        .desired_width(f32::INFINITY),
                );

                if modal.request_initial_focus {
                    token_resp.request_focus();
                    modal.request_initial_focus = false;
                }

                let enter_pressed = (token_resp.lost_focus() || label_resp.lost_focus())
                    && ui.input(|i| i.key_pressed(egui::Key::Enter));

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Token is kept in memory only").small().weak());

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if can_close && ui.button("Close").clicked() {
                            *action = AccountsModalAction::Close;
                        }

                        let can_submit = !modal.token_input.trim().is_empty();
                        let submit_label = if is_empty { "Connect" } else { "Add" };
                        if ui
                            .add_enabled(can_submit, egui::Button::new(submit_label))
                            .clicked()
                            || (enter_pressed && can_submit)
                        {
                            let token = modal.token_input.trim().to_owned();
                            let custom_label = {
                                let trimmed = modal.label_input.trim();
                                (!trimmed.is_empty()).then(|| trimmed.to_owned())
                            };
                            *action = AccountsModalAction::AddToken {
                                token,
                                custom_label,
                            };
                        }
                    });
                });
            }
        }
    });
}

fn render_totp_step(
    ui: &mut egui::Ui,
    modal: &mut AccountsModal,
    busy: bool,
    action: &mut AccountsModalAction,
) {
    let Some(totp) = &mut modal.totp else {
        return;
    };

    ui.label("Enter the 6-digit code from your authenticator app.");
    ui.label(RichText::new(&totp.email).small().weak());
    ui.add_space(6.0);

    ui.add_enabled_ui(!busy, |ui| {
        if totp.devices.len() > 1 {
            let current_name = totp
                .selected_device()
                .map(device_display_name)
                .unwrap_or("Authenticator");
            egui::ComboBox::from_id_salt("totp_device_picker")
                .selected_text(current_name)
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    for (idx, device) in totp.devices.iter().enumerate() {
                        ui.selectable_value(
                            &mut totp.selected_idx,
                            idx,
                            device_display_name(device),
                        );
                    }
                });
            ui.add_space(4.0);
        }

        let code_resp = ui.add(
            egui::TextEdit::singleline(&mut totp.code_input)
                .hint_text("000000")
                .desired_width(f32::INFINITY),
        );

        if totp.request_focus {
            code_resp.request_focus();
            totp.request_focus = false;
        }

        let enter_pressed = code_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Back").clicked() {
                *action = AccountsModalAction::CancelTotp {
                    account_id: totp.account_id.clone(),
                };
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let code_trimmed = totp.code_input.trim();
                let can_verify = !code_trimmed.is_empty() && totp.selected_device().is_some();
                if (ui
                    .add_enabled(can_verify, egui::Button::new("Verify"))
                    .clicked()
                    || (enter_pressed && can_verify))
                    && let Some(device) = totp.selected_device()
                {
                    *action = AccountsModalAction::VerifyTotp {
                        account_id: totp.account_id.clone(),
                        device_id: device.id.clone(),
                        code: code_trimmed.to_owned(),
                    };
                }
            });
        });
    });
}

fn device_display_name(device: &TotpDevice) -> &str {
    let trimmed = device.name.trim();
    if trimmed.is_empty() {
        &device.id
    } else {
        trimmed
    }
}

fn render_account_row(
    ui: &mut egui::Ui,
    modal: &mut AccountsModal,
    item: &AccountListItem,
    action: &mut AccountsModalAction,
) {
    let is_editing = modal.editing.as_ref().is_some_and(|(id, _)| id == &item.id);

    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        if is_editing {
            let mut commit = false;
            let mut cancel = ui.input(|i| i.key_pressed(egui::Key::Escape));

            ui.horizontal(|ui| {
                if let Some((_, draft)) = &mut modal.editing {
                    let resp = ui.add(
                        egui::TextEdit::singleline(draft)
                            .desired_width((ui.available_width() - 120.0).max(120.0)),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        commit = true;
                    }
                }
                if ui.button("Save").clicked() {
                    commit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });

            if commit && let Some((id, draft)) = modal.editing.take() {
                let trimmed = draft.trim().to_owned();
                if !trimmed.is_empty() {
                    *action = AccountsModalAction::RenameAccount {
                        account_id: id,
                        new_label: trimmed,
                    };
                }
            } else if cancel {
                modal.editing = None;
            }
            return;
        }

        ui.horizontal(|ui| {
            let label_text = if item.active {
                RichText::new(&item.label).strong()
            } else {
                RichText::new(&item.label)
            };

            if ui.selectable_label(item.active, label_text).clicked() && !item.active {
                *action = AccountsModalAction::SwitchAccount(item.id.clone());
            }

            if item.pending_changes > 0 {
                ui.label(
                    RichText::new(format!("[{}]", item.pending_changes))
                        .color(color_modified(ui))
                        .strong(),
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(!modal.connecting, |ui| {
                    let remove_label = if item.source.is_login_session() {
                        "Log out"
                    } else {
                        "Disconnect"
                    };
                    if ui.button(remove_label).clicked() {
                        *action = AccountsModalAction::RemoveAccount(item.id.clone());
                    }
                    if ui.button("Rename").clicked() {
                        modal.editing = Some((item.id.clone(), item.label.clone()));
                    }
                    if item.failed
                        && !item.source.is_login_session()
                        && ui.button("Retry").clicked()
                    {
                        *action = AccountsModalAction::ReconnectAccount(item.id.clone());
                    }
                });
            });
        });

        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{} · {}", item.source.label(), item.status_tag))
                    .small()
                    .weak(),
            );
            if let Some(email) = &item.email
                && email != &item.label
            {
                ui.label(RichText::new(format!("· {email}")).small().weak());
            }
        });
    });
}
