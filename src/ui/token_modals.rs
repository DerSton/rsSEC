use desec::api::tokens::{NewTokenPolicy, TokenUpdate};
use eframe::egui::{self, RichText};

use crate::token::scrub_secret;
use crate::ui::theme::{color_added, color_deleted, color_modified};

#[derive(Debug, Clone, Default)]
pub struct CreateTokenModal {
    pub name: String,
    pub perm_create_domain: bool,
    pub perm_delete_domain: bool,
    pub perm_manage_tokens: bool,
    pub auto_policy: bool,
    pub creating: bool,
    pub error: Option<String>,
}

impl CreateTokenModal {
    pub fn new() -> Self {
        Self::default()
    }
}

pub enum CreateTokenAction {
    None,
    Create {
        update: TokenUpdate,
        initial_policies: Vec<NewTokenPolicy>,
    },
    Cancel,
}

pub fn render_create_token_modal(
    ctx: &egui::Context,
    modal: &mut CreateTokenModal,
) -> CreateTokenAction {
    if !modal.creating && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return CreateTokenAction::Cancel;
    }

    let mut action = CreateTokenAction::None;

    egui::Window::new("New Token")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(340.0)
        .show(ctx, |ui| {
            ui.set_min_width(320.0);

            ui.add_enabled_ui(!modal.creating, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut modal.name)
                        .hint_text("Token name")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                ui.checkbox(&mut modal.perm_create_domain, "Create domains");
                ui.checkbox(&mut modal.perm_delete_domain, "Delete domains");
                ui.checkbox(&mut modal.perm_manage_tokens, "Manage tokens");
                ui.checkbox(&mut modal.auto_policy, "Auto-policy");
            });

            if modal.creating {
                ui.add_space(4.0);
                ui.spinner();
            } else if let Some(err) = &modal.error {
                ui.add_space(4.0);
                ui.label(RichText::new(err).color(color_deleted(ui)));
            }

            ui.add_space(6.0);
            ui.separator();
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!modal.creating, |ui| {
                    if ui.button("Create").clicked() {
                        let update = TokenUpdate::new()
                            .name(modal.name.trim())
                            .perm_create_domain(modal.perm_create_domain)
                            .perm_delete_domain(modal.perm_delete_domain)
                            .perm_manage_tokens(modal.perm_manage_tokens)
                            .auto_policy(modal.auto_policy);
                        action = CreateTokenAction::Create {
                            update,
                            initial_policies: Vec::new(),
                        };
                    }
                    if ui.button("Cancel").clicked() {
                        action = CreateTokenAction::Cancel;
                    }
                });
            });
        });

    action
}

/// Modal showing a newly created token's one-time secret (scrubbed from RAM on drop).
#[derive(Debug)]
pub struct CreatedTokenSecretModal {
    pub token_name: String,
    pub secret: String,
    pub copied: bool,
}

impl Drop for CreatedTokenSecretModal {
    fn drop(&mut self) {
        scrub_secret(&mut self.secret);
    }
}

/// Returns `true` when the modal should be closed.
pub fn render_created_secret_modal(
    ctx: &egui::Context,
    modal: &mut CreatedTokenSecretModal,
) -> bool {
    let mut close = false;

    egui::Window::new("Token Created")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(440.0)
        .show(ctx, |ui| {
            ui.set_min_width(420.0);

            if !modal.token_name.is_empty() {
                ui.strong(&modal.token_name);
            }
            ui.label(RichText::new("Shown once — copy now.").color(color_modified(ui)));
            ui.add_space(4.0);

            ui.horizontal(|ui| {
                let mut ro = modal.secret.clone();
                ui.add(
                    egui::TextEdit::singleline(&mut ro)
                        .code_editor()
                        .desired_width(330.0),
                );
                scrub_secret(&mut ro);

                if ui.button("Copy").clicked() {
                    ctx.copy_text(modal.secret.clone());
                    modal.copied = true;
                }
            });

            if modal.copied {
                ui.label(RichText::new("Copied.").color(color_added(ui)));
            }

            ui.add_space(6.0);
            ui.separator();
            if ui.button("Done").clicked() {
                close = true;
            }
        });

    close
}
