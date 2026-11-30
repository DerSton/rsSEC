use eframe::egui::{self, RichText, Ui};

use crate::model::RECORD_TYPES;
use crate::state::{TokenEntry, TokenManagerState};
use crate::token_model::{
    DurationDraft, PolicyRule, PolicyScopeMode, PolicySelector, TokenPolicyState,
    parse_subnet_or_ip,
};
use crate::ui::theme::{color_added, color_deleted};

#[derive(Default)]
pub struct TokensViewAction {
    pub retry_fetch: bool,
}

pub fn render_tokens_view(
    ui: &mut Ui,
    mgr: &mut TokenManagerState,
    account_domains: &[String],
    blocked: bool,
) -> TokensViewAction {
    let mut action = TokensViewAction::default();

    if mgr.permission_denied {
        ui.centered_and_justified(|ui| {
            ui.vertical_centered(|ui| {
                ui.label("HTTP 403 — Token lacks perm_manage_tokens.");
                ui.add_space(6.0);
                if ui
                    .add_enabled(!blocked, egui::Button::new("Retry"))
                    .clicked()
                {
                    action.retry_fetch = true;
                }
            });
        });
        return action;
    }

    if mgr.loading && !mgr.loaded {
        ui.centered_and_justified(|ui| {
            ui.label("Loading...");
        });
        return action;
    }

    let Some(selected_id) = mgr.selected_token_id else {
        ui.centered_and_justified(|ui| {
            ui.label("No tokens.");
        });
        return action;
    };

    let Some(entry) = mgr.tokens.iter_mut().find(|t| t.remote.id == selected_id) else {
        return action;
    };

    let busy = blocked || entry.saving;

    if let Some(err) = &entry.error {
        ui.label(RichText::new(err).color(color_deleted(ui)));
        ui.separator();
    }

    egui::ScrollArea::vertical()
        .id_salt(("token_view_scroll", selected_id))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_enabled_ui(!busy, |ui| {
                render_settings_section(ui, entry);
                ui.add_space(10.0);
                render_policies_card(ui, entry, account_domains);
            });
        });

    action
}

fn render_policies_card(ui: &mut Ui, entry: &mut TokenEntry, account_domains: &[String]) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        if entry.loading_policies && entry.policies.is_none() {
            ui.strong("Policies");
            ui.separator();
            ui.label("Loading...");
            return;
        }

        let Some(policy_state) = &mut entry.policies else {
            ui.strong("Policies");
            return;
        };

        let mode = policy_state.scope_mode();
        let mode_label = match mode {
            PolicyScopeMode::Unrestricted => RichText::new("Unrestricted"),
            PolicyScopeMode::DenyByDefault => RichText::new("Read-Only").color(color_deleted(ui)),
            PolicyScopeMode::AllowByDefault => RichText::new("Read-Write").color(color_added(ui)),
        };

        ui.horizontal(|ui| {
            ui.strong("Policies");
            ui.separator();
            ui.label("Default");

            egui::ComboBox::from_id_salt("policy_default_mode")
                .selected_text(mode_label)
                .width(120.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(mode == PolicyScopeMode::Unrestricted, "Unrestricted")
                        .clicked()
                        && mode != PolicyScopeMode::Unrestricted
                    {
                        policy_state.set_scope_mode(PolicyScopeMode::Unrestricted);
                        entry.draft.auto_policy = false;
                    }
                    if ui
                        .selectable_label(
                            mode == PolicyScopeMode::DenyByDefault,
                            RichText::new("Read-Only").color(color_deleted(ui)),
                        )
                        .clicked()
                        && mode != PolicyScopeMode::DenyByDefault
                    {
                        policy_state.set_scope_mode(PolicyScopeMode::DenyByDefault);
                    }
                    if ui
                        .add_enabled(
                            !entry.draft.auto_policy,
                            egui::Button::selectable(
                                mode == PolicyScopeMode::AllowByDefault,
                                RichText::new("Read-Write").color(color_added(ui)),
                            ),
                        )
                        .clicked()
                        && mode != PolicyScopeMode::AllowByDefault
                    {
                        policy_state.set_scope_mode(PolicyScopeMode::AllowByDefault);
                    }
                });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Add Rule").clicked() {
                    if policy_state.scope_mode() == PolicyScopeMode::Unrestricted {
                        policy_state.set_scope_mode(PolicyScopeMode::DenyByDefault);
                    }
                    let default_dom = account_domains.first().cloned();
                    let default_perm = policy_state.scope_mode() == PolicyScopeMode::DenyByDefault;
                    policy_state.local.push(PolicyRule {
                        id: None,
                        selector: PolicySelector::new(default_dom, None, None),
                        perm_write: default_perm,
                    });
                }
            });
        });

        let mut specific_indices: Vec<usize> = policy_state
            .local
            .iter()
            .enumerate()
            .filter(|(_, r)| !r.selector.is_default())
            .map(|(i, _)| i)
            .collect();
        specific_indices.sort_by(|&a, &b| {
            policy_state.local[a]
                .selector
                .cmp(&policy_state.local[b].selector)
        });

        if specific_indices.is_empty() {
            return;
        }

        ui.separator();
        render_rules_grid(ui, policy_state, &specific_indices, account_domains);
    });
}

fn render_rules_grid(
    ui: &mut Ui,
    policy_state: &mut TokenPolicyState,
    specific_indices: &[usize],
    account_domains: &[String],
) {
    let mut remove_idx: Option<usize> = None;

    egui::Grid::new("policy_rules_grid")
        .num_columns(5)
        .spacing([12.0, 6.0])
        .striped(true)
        .show(ui, |ui| {
            ui.strong("Mode");
            ui.strong("Domain");
            ui.strong("Subname");
            ui.strong("Type");
            ui.label("");
            ui.end_row();

            for &idx in specific_indices {
                let rule = &mut policy_state.local[idx];

                let mode_text = if rule.perm_write {
                    RichText::new("Read-Write").color(color_added(ui))
                } else {
                    RichText::new("Read-Only").color(color_deleted(ui))
                };
                egui::ComboBox::from_id_salt(("pol_mode", idx))
                    .selected_text(mode_text)
                    .width(105.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut rule.perm_write,
                            true,
                            RichText::new("Read-Write").color(color_added(ui)),
                        );
                        ui.selectable_value(
                            &mut rule.perm_write,
                            false,
                            RichText::new("Read-Only").color(color_deleted(ui)),
                        );
                    });

                let domain_label = rule.selector.domain.as_deref().unwrap_or("*").to_owned();
                egui::ComboBox::from_id_salt(("pol_dom", idx))
                    .selected_text(domain_label)
                    .width(260.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(rule.selector.domain.is_none(), "*")
                            .clicked()
                        {
                            rule.selector.domain = None;
                            rule.selector.subname = None;
                        }
                        for dom in account_domains {
                            let selected = rule.selector.domain.as_deref() == Some(dom.as_str());
                            if ui.selectable_label(selected, dom).clicked() {
                                rule.selector.domain = Some(dom.clone());
                            }
                        }
                    });

                if rule.selector.domain.is_some() {
                    let mut edit_val = rule.selector.editable_subname_text();
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut edit_val)
                            .code_editor()
                            .hint_text("* / @")
                            .desired_width(240.0),
                    );
                    if resp.changed() {
                        rule.selector.subname = PolicySelector::parse_subname_input(&edit_val);
                    }
                } else {
                    ui.label("*");
                }

                let rtype_label = rule.selector.rtype.as_deref().unwrap_or("*").to_owned();
                egui::ComboBox::from_id_salt(("pol_type", idx))
                    .selected_text(rtype_label)
                    .width(110.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(rule.selector.rtype.is_none(), "*")
                            .clicked()
                        {
                            rule.selector.rtype = None;
                        }
                        for &rt in RECORD_TYPES {
                            let selected = rule.selector.rtype.as_deref() == Some(rt);
                            if ui.selectable_label(selected, rt).clicked() {
                                rule.selector.rtype = Some(rt.to_owned());
                            }
                        }
                    });

                if ui.small_button("Remove").clicked() {
                    remove_idx = Some(idx);
                }

                ui.end_row();
            }
        });

    if let Some(idx) = remove_idx {
        policy_state.local.remove(idx);
    }
}

fn render_settings_section(ui: &mut Ui, entry: &mut TokenEntry) {
    ui.columns(2, |cols| {
        egui::Frame::group(cols[0].style()).show(&mut cols[0], |ui| {
            ui.set_min_width(ui.available_width());
            ui.strong("General");
            ui.separator();
            egui::Grid::new("token_general_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Name");
                    ui.add(
                        egui::TextEdit::singleline(&mut entry.draft.name)
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();

                    ui.label("Tags");
                    ui.horizontal_wrapped(|ui| {
                        let mut remove_tag_idx: Option<usize> = None;
                        for (idx, tag) in entry.draft.tags.iter().enumerate() {
                            if ui.small_button(format!("#{tag} ×")).clicked() {
                                remove_tag_idx = Some(idx);
                            }
                        }
                        if let Some(idx) = remove_tag_idx {
                            entry.draft.tags.remove(idx);
                        }

                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut entry.draft.tag_input)
                                .hint_text("add tag")
                                .desired_width(88.0),
                        );
                        let enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (enter || ui.small_button("+").clicked())
                            && !entry.draft.tag_input.trim().is_empty()
                        {
                            entry.draft.add_tags_from_input();
                        }
                    });
                    ui.end_row();

                    ui.label("Permissions");
                    ui.vertical(|ui| {
                        ui.checkbox(&mut entry.draft.perm_create_domain, "Create domains");
                        ui.checkbox(&mut entry.draft.perm_delete_domain, "Delete domains");
                        ui.checkbox(&mut entry.draft.perm_manage_tokens, "Manage tokens");
                        if ui
                            .checkbox(&mut entry.draft.auto_policy, "Auto-policy")
                            .changed()
                            && entry.draft.auto_policy
                            && let Some(pol) = &mut entry.policies
                            && pol.scope_mode() != PolicyScopeMode::DenyByDefault
                        {
                            pol.set_scope_mode(PolicyScopeMode::DenyByDefault);
                        }
                    });
                    ui.end_row();
                });
        });

        cols[0].add_space(8.0);

        egui::Frame::group(cols[0].style()).show(&mut cols[0], |ui| {
            ui.set_min_width(ui.available_width());
            ui.strong("Expiration");
            ui.separator();
            egui::Grid::new("token_expiration_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Max Age");
                    render_duration_row(ui, &mut entry.draft.max_age);
                    ui.end_row();

                    ui.label("Max Unused");
                    render_duration_row(ui, &mut entry.draft.max_unused);
                    ui.end_row();
                });
        });

        egui::Frame::group(cols[1].style()).show(&mut cols[1], |ui| {
            ui.set_min_width(ui.available_width());
            ui.strong("Info");
            ui.separator();
            egui::Grid::new("token_info_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("ID");
                    ui.horizontal(|ui| {
                        let id_str = entry.remote.id.to_string();
                        ui.monospace(&id_str);
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(id_str);
                        }
                    });
                    ui.end_row();

                    ui.label("Status");
                    if entry.remote.is_valid {
                        ui.label(RichText::new("Valid").color(color_added(ui)));
                    } else {
                        ui.label(RichText::new("Expired").color(color_deleted(ui)));
                    }
                    ui.end_row();

                    ui.label("Created");
                    ui.label(&entry.remote.created);
                    ui.end_row();

                    ui.label("Last Used");
                    ui.label(entry.remote.last_used.as_deref().unwrap_or("Never"));
                    ui.end_row();
                });
        });

        cols[1].add_space(8.0);

        egui::Frame::group(cols[1].style()).show(&mut cols[1], |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.strong("Allowed Subnets");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Add").clicked() {
                        entry.draft.allowed_subnets.push(String::new());
                    }
                });
            });
            ui.separator();
            render_subnets_list(ui, &mut entry.draft.allowed_subnets);
        });
    });
}

fn render_duration_row(ui: &mut Ui, draft: &mut DurationDraft) {
    ui.horizontal(|ui| {
        if ui.checkbox(&mut draft.enabled, "").changed()
            && draft.enabled
            && draft.days == "0"
            && draft.hours == "0"
            && draft.minutes == "0"
        {
            draft.days = "7".to_owned();
        }
        ui.add_enabled_ui(draft.enabled, |ui| {
            ui.add(egui::TextEdit::singleline(&mut draft.days).desired_width(44.0));
            ui.label("d");
            ui.add(egui::TextEdit::singleline(&mut draft.hours).desired_width(36.0));
            ui.label("h");
            ui.add(egui::TextEdit::singleline(&mut draft.minutes).desired_width(36.0));
            ui.label("m");
        });
    });
}

fn render_subnets_list(ui: &mut Ui, subnets: &mut Vec<String>) {
    let mut remove_idx: Option<usize> = None;
    let can_remove = subnets.len() > 1;

    for (idx, cidr) in subnets.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            let is_empty = cidr.trim().is_empty();
            let valid = !is_empty && parse_subnet_or_ip(cidr).is_ok();
            let mut edit = egui::TextEdit::singleline(cidr)
                .code_editor()
                .hint_text("IP / CIDR")
                .desired_width(220.0);
            if !is_empty && !valid {
                edit = edit.text_color(color_deleted(ui));
            }
            ui.add(edit);

            if can_remove && ui.button("Remove").clicked() {
                remove_idx = Some(idx);
            }
        });
    }

    if let Some(idx) = remove_idx {
        subnets.remove(idx);
    }
}
