use eframe::egui::{self, RichText};
use uuid::Uuid;

use crate::model::{DiffSummary, Timestamp, ZoneState};
use crate::state::{AccountViewMode, ConnectionState, TokenEntry};
use crate::ui::accounts_modal::AccountsModal;
use crate::ui::theme::{color_added, color_deleted, color_modified};
use crate::ui::token_modals::CreateTokenModal;
use crate::ui::zonefile_modal::{ExportZoneModal, ImportZoneModal};

use super::DesecApp;
use super::modals::ConfirmDiscard;

#[derive(Default)]
struct TopBarSnapshot {
    connected: bool,
    account_busy: bool,
    view_mode: AccountViewMode,
    token_pending: usize,
    domain_items: Vec<(String, usize)>,
    active_domain: Option<String>,
    active_loading: bool,
    summary: DiffSummary,
    has_zone: bool,
    token_items: Vec<(Uuid, String, String, usize)>,
    available_tags: Vec<String>,
    tag_filter: Option<String>,
    selected_token_id: Option<Uuid>,
    selected_token_name: Option<String>,
    selected_token_dirty: bool,
    selected_token_pending: usize,
    tokens_busy: bool,
    tokens_denied: bool,
}

impl DesecApp {
    pub(super) fn render_account_tabs(&mut self, ui: &mut egui::Ui) {
        if self.accounts.is_empty() {
            return;
        }

        let modal_open = self.has_open_modal();
        let mut switch_to: Option<String> = None;
        let mut open_add = false;

        egui::Panel::top("account_tabs").show(ui, |ui| {
            ui.add_enabled_ui(!modal_open, |ui| {
                egui::ScrollArea::horizontal()
                    .id_salt("account_tabs_scroll")
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            for acc in &self.accounts {
                                let is_active =
                                    self.active_account_id.as_deref() == Some(acc.id.as_str());
                                let pending = acc.pending_changes();
                                let dirty_domains = acc.dirty_domain_count();

                                let display = if pending > 0 {
                                    format!("{} [{}]", acc.label, pending)
                                } else {
                                    acc.label.clone()
                                };

                                let mut rich = RichText::new(display);
                                if is_active {
                                    rich = rich.strong();
                                }
                                if pending > 0 {
                                    rich = rich.color(color_modified(ui));
                                } else if acc.connection == ConnectionState::Expired {
                                    rich = rich.color(color_deleted(ui));
                                }

                                let resp = ui.selectable_label(is_active, rich);
                                if resp.clicked() && !is_active {
                                    switch_to = Some(acc.id.clone());
                                }
                                resp.on_hover_ui(|ui| {
                                    ui.label(format!(
                                        "{} · {}",
                                        acc.source.label(),
                                        acc.connection.tag()
                                    ));
                                    if let Some(meta) = &acc.meta {
                                        match (meta.domains_under_management, meta.limit_domains) {
                                            (Some(used), Some(limit)) => {
                                                ui.label(format!("Domains: {used} / {limit}"));
                                            }
                                            (None, Some(limit)) => {
                                                ui.label(format!("Domain limit: {limit}"));
                                            }
                                            (Some(used), None) => {
                                                ui.label(format!("Domains: {used}"));
                                            }
                                            (None, None) => {}
                                        }
                                        ui.label(format!("Created: {}", meta.created.formatted));
                                    }
                                    if pending > 0 {
                                        ui.label(format!(
                                            "{pending} pending change(s) in {dirty_domains} domain(s)"
                                        ));
                                    }
                                });
                            }

                            if ui.button("+").on_hover_text("Add account").clicked() {
                                open_add = true;
                            }
                        });
                    });
            });
        });

        if let Some(id) = switch_to {
            self.activate_account(&id);
        }
        if open_add {
            self.accounts_modal = Some(AccountsModal::new());
        }
    }

    fn top_bar_snapshot(&self) -> TopBarSnapshot {
        let Some(acc) = self.active_account() else {
            return TopBarSnapshot::default();
        };

        let domain_items = acc
            .domains
            .values()
            .map(|d| (d.name.clone(), d.pending_changes()))
            .collect();
        let active_dom = acc.active_domain();
        let summary = active_dom
            .and_then(|d| d.zone.as_ref())
            .map(ZoneState::summary)
            .unwrap_or_default();
        let tag_filter = acc.token_manager.tag_filter.clone();
        let available_tags = acc.token_manager.available_tags();
        let token_items = acc
            .token_manager
            .tokens
            .iter()
            .filter(|t| {
                tag_filter
                    .as_deref()
                    .is_none_or(|tag| t.draft.tags.iter().any(|x| x == tag))
            })
            .map(|t| {
                (
                    t.remote.id,
                    token_display_name(t),
                    format_tags_suffix(&t.draft.tags),
                    t.pending_changes(),
                )
            })
            .collect();
        let sel_tok = acc.token_manager.selected();

        TopBarSnapshot {
            connected: acc.is_connected(),
            account_busy: acc.is_account_busy(),
            view_mode: acc.view_mode,
            token_pending: acc.token_manager.pending_changes(),
            domain_items,
            active_domain: acc.active_domain.clone(),
            active_loading: active_dom.is_some_and(|d| d.loading),
            summary,
            has_zone: active_dom.is_some_and(|d| d.zone.is_some()),
            token_items,
            available_tags,
            tag_filter,
            selected_token_id: acc.token_manager.selected_token_id,
            selected_token_name: sel_tok.map(token_display_name),
            selected_token_dirty: sel_tok.is_some_and(TokenEntry::is_dirty),
            selected_token_pending: sel_tok.map_or(0, TokenEntry::pending_changes),
            tokens_busy: acc.token_manager.is_busy(),
            tokens_denied: acc.token_manager.permission_denied,
        }
    }

    pub(super) fn render_top_bar(&mut self, ui: &mut egui::Ui) {
        let modal_open = self.has_open_modal();
        let active_id = self.active_account_id.clone();
        let snap = self.top_bar_snapshot();

        let can_switch = snap.connected && !modal_open && !snap.account_busy;
        let can_act_on_zone = can_switch && !snap.active_loading;
        let can_act_on_tokens = can_switch && !snap.tokens_busy && !snap.tokens_denied;

        let mut switch_view_mode: Option<AccountViewMode> = None;
        let mut switched_to: Option<String> = None;
        let mut refresh_clicked = false;
        let mut export_clicked = false;
        let mut import_clicked = false;
        let mut discard_clicked = false;
        let mut selected_token_changed: Option<Uuid> = None;
        let mut tag_filter_changed: Option<Option<String>> = None;
        let mut refresh_tokens_clicked = false;
        let mut new_token_clicked = false;
        let mut save_token_clicked = false;
        let mut discard_token_clicked = false;
        let mut delete_token_clicked = false;

        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(can_switch, |ui| {
                    if ui
                        .selectable_label(snap.view_mode == AccountViewMode::Zones, "Zones")
                        .clicked()
                        && snap.view_mode != AccountViewMode::Zones
                    {
                        switch_view_mode = Some(AccountViewMode::Zones);
                    }
                    let tokens_label = if snap.token_pending > 0 {
                        RichText::new(format!("Tokens [{}]", snap.token_pending))
                            .color(color_modified(ui))
                    } else {
                        RichText::new("Tokens")
                    };
                    if ui
                        .selectable_label(snap.view_mode == AccountViewMode::Tokens, tokens_label)
                        .clicked()
                        && snap.view_mode != AccountViewMode::Tokens
                    {
                        switch_view_mode = Some(AccountViewMode::Tokens);
                    }
                });

                ui.separator();

                if snap.view_mode == AccountViewMode::Zones {
                    ui.label("Zone");
                    let current_label = snap.active_domain.as_deref().unwrap_or("None");
                    ui.add_enabled_ui(can_switch, |ui| {
                        egui::ComboBox::from_id_salt("domain_selector")
                            .selected_text(current_label)
                            .width(260.0)
                            .show_ui(ui, |ui| {
                                for (name, pending) in &snap.domain_items {
                                    let selected =
                                        snap.active_domain.as_deref() == Some(name.as_str());
                                    let label = if *pending > 0 {
                                        RichText::new(format!("{name} [{pending}]"))
                                            .color(color_modified(ui))
                                    } else {
                                        RichText::new(name)
                                    };
                                    if ui.selectable_label(selected, label).clicked() && !selected {
                                        switched_to = Some(name.clone());
                                    }
                                }
                            });
                    });
                    if ui
                        .add_enabled(can_act_on_zone, egui::Button::new("Fetch"))
                        .clicked()
                    {
                        refresh_clicked = true;
                    }
                    if ui
                        .add_enabled(
                            can_act_on_zone && snap.has_zone,
                            egui::Button::new("Export"),
                        )
                        .clicked()
                    {
                        export_clicked = true;
                    }
                    if ui
                        .add_enabled(
                            can_act_on_zone && snap.has_zone,
                            egui::Button::new("Import"),
                        )
                        .clicked()
                    {
                        import_clicked = true;
                    }
                } else {
                    ui.label("Token");
                    let current_tok = snap.selected_token_name.as_deref().unwrap_or("None");
                    ui.add_enabled_ui(can_act_on_tokens, |ui| {
                        if !snap.available_tags.is_empty() || snap.tag_filter.is_some() {
                            let tag_label = snap
                                .tag_filter
                                .as_deref()
                                .map(|t| format!("#{t}"))
                                .unwrap_or_else(|| "All tags".to_owned());
                            egui::ComboBox::from_id_salt("token_tag_filter")
                                .selected_text(tag_label)
                                .width(110.0)
                                .show_ui(ui, |ui| {
                                    if ui
                                        .selectable_label(snap.tag_filter.is_none(), "All tags")
                                        .clicked()
                                        && snap.tag_filter.is_some()
                                    {
                                        tag_filter_changed = Some(None);
                                    }
                                    for tag in &snap.available_tags {
                                        let selected =
                                            snap.tag_filter.as_deref() == Some(tag.as_str());
                                        if ui
                                            .selectable_label(selected, format!("#{tag}"))
                                            .clicked()
                                            && !selected
                                        {
                                            tag_filter_changed = Some(Some(tag.clone()));
                                        }
                                    }
                                });
                        }

                        egui::ComboBox::from_id_salt("token_selector")
                            .selected_text(current_tok)
                            .width(240.0)
                            .show_ui(ui, |ui| {
                                for (id, name, tags, pending) in &snap.token_items {
                                    let selected = snap.selected_token_id == Some(*id);
                                    let display = match (tags.is_empty(), *pending > 0) {
                                        (true, false) => name.clone(),
                                        (true, true) => format!("{name} [{pending}]"),
                                        (false, false) => format!("{name}  {tags}"),
                                        (false, true) => format!("{name}  {tags} [{pending}]"),
                                    };
                                    let label = if *pending > 0 {
                                        RichText::new(display).color(color_modified(ui))
                                    } else {
                                        RichText::new(display)
                                    };
                                    if ui.selectable_label(selected, label).clicked() && !selected {
                                        selected_token_changed = Some(*id);
                                    }
                                }
                            });

                        if ui.button("Fetch").clicked() {
                            refresh_tokens_clicked = true;
                        }
                        if ui.button("New").clicked() {
                            new_token_clicked = true;
                        }
                        if snap.selected_token_id.is_some()
                            && ui
                                .button(RichText::new("Delete").color(color_deleted(ui)))
                                .clicked()
                        {
                            delete_token_clicked = true;
                        }
                    });
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!modal_open, egui::Button::new("About"))
                        .clicked()
                    {
                        self.show_about_modal = true;
                    }
                    let accounts_btn = if self.accounts.is_empty() {
                        "Log in"
                    } else {
                        "Accounts"
                    };
                    if ui
                        .add_enabled(!modal_open, egui::Button::new(accounts_btn))
                        .clicked()
                    {
                        self.accounts_modal = Some(AccountsModal::new());
                    }

                    if snap.view_mode == AccountViewMode::Zones {
                        let dirty = !snap.summary.is_empty();
                        ui.add_enabled_ui(dirty && can_act_on_zone, |ui| {
                            if ui.button("Apply").clicked() {
                                self.show_review_modal = true;
                            }
                            if ui.button("Discard").clicked() {
                                discard_clicked = true;
                            }
                        });

                        if dirty {
                            if snap.summary.deleted > 0 {
                                ui.label(
                                    RichText::new(format!("-{}", snap.summary.deleted))
                                        .color(color_deleted(ui))
                                        .strong(),
                                );
                            }
                            if snap.summary.modified > 0 {
                                ui.label(
                                    RichText::new(format!("~{}", snap.summary.modified))
                                        .color(color_modified(ui))
                                        .strong(),
                                );
                            }
                            if snap.summary.added > 0 {
                                ui.label(
                                    RichText::new(format!("+{}", snap.summary.added))
                                        .color(color_added(ui))
                                        .strong(),
                                );
                            }
                        } else if snap.has_zone {
                            ui.label("Synced");
                        }
                    } else if snap.selected_token_id.is_some() {
                        ui.add_enabled_ui(snap.selected_token_dirty && can_act_on_tokens, |ui| {
                            if ui.button("Save").clicked() {
                                save_token_clicked = true;
                            }
                            if ui.button("Discard").clicked() {
                                discard_token_clicked = true;
                            }
                        });

                        if snap.selected_token_dirty {
                            ui.label(
                                RichText::new(format!("~{}", snap.selected_token_pending))
                                    .color(color_modified(ui))
                                    .strong(),
                            );
                        } else {
                            ui.label("Synced");
                        }
                    }
                });
            });
        });

        let Some(account_id) = active_id else {
            return;
        };

        if let Some(new_mode) = switch_view_mode {
            let needs_fetch_tokens = if let Some(acc) = self.account_mut(&account_id) {
                acc.view_mode = new_mode;
                new_mode == AccountViewMode::Tokens
                    && !acc.token_manager.loaded
                    && !acc.token_manager.loading
            } else {
                false
            };
            if needs_fetch_tokens {
                self.request_fetch_tokens(&account_id);
            }
        } else if let Some(domain) = switched_to {
            self.select_domain(&account_id, domain);
        } else if refresh_clicked {
            self.request_refresh_active(&account_id);
        } else if export_clicked {
            if let Some(zone) = self
                .active_account()
                .and_then(|a| a.active_domain())
                .and_then(|d| d.zone.as_ref())
            {
                self.export_modal = Some(ExportZoneModal::from_zone(zone));
            }
        } else if import_clicked {
            if let Some(zone) = self
                .active_account()
                .and_then(|a| a.active_domain())
                .and_then(|d| d.zone.as_ref())
            {
                self.import_modal = Some(ImportZoneModal::new(zone.domain.clone()));
            }
        } else if discard_clicked
            && let Some(acc) = self.active_account_mut()
            && let Some(dom) = acc.active_domain_mut()
            && let Some(zone) = &mut dom.zone
        {
            zone.discard_all();
        } else if let Some(new_filter) = tag_filter_changed {
            let fetch_tid = if let Some(acc) = self.account_mut(&account_id) {
                acc.token_manager.tag_filter = new_filter.clone();
                if let Some(tag) = new_filter.as_deref() {
                    let current_matches = acc
                        .token_manager
                        .selected()
                        .is_some_and(|t| t.draft.tags.iter().any(|x| x == tag));
                    if !current_matches
                        && let Some(first_id) = acc
                            .token_manager
                            .tokens
                            .iter()
                            .find(|t| t.draft.tags.iter().any(|x| x == tag))
                            .map(|t| t.remote.id)
                    {
                        acc.token_manager.selected_token_id = Some(first_id);
                    }
                }
                acc.token_manager
                    .selected()
                    .filter(|e| e.policies.is_none() && !e.loading_policies)
                    .map(|e| e.remote.id)
            } else {
                None
            };
            if let Some(tid) = fetch_tid {
                self.request_fetch_token_policies(&account_id, tid);
            }
        } else if let Some(tid) = selected_token_changed {
            let needs_fetch = if let Some(acc) = self.account_mut(&account_id) {
                acc.token_manager.selected_token_id = Some(tid);
                acc.token_manager
                    .selected()
                    .is_some_and(|e| e.policies.is_none() && !e.loading_policies)
            } else {
                false
            };
            if needs_fetch {
                self.request_fetch_token_policies(&account_id, tid);
            }
        } else if refresh_tokens_clicked {
            self.request_fetch_tokens(&account_id);
        } else if new_token_clicked {
            self.create_token_modal = Some(CreateTokenModal::new());
        } else if save_token_clicked && let Some(tid) = snap.selected_token_id {
            self.request_save_token(&account_id, tid);
        } else if discard_token_clicked
            && let Some(tid) = snap.selected_token_id
            && let Some(acc) = self.account_mut(&account_id)
            && let Some(entry) = acc.token_manager.entry_mut(tid)
        {
            entry.discard_changes();
        } else if delete_token_clicked
            && let Some(tid) = snap.selected_token_id
            && let Some(name) = snap.selected_token_name
        {
            self.confirm_discard = Some(ConfirmDiscard::DeleteToken {
                account_id,
                token_id: tid,
                token_name: name,
            });
        }
    }

    pub(super) fn render_bottom_bar(&mut self, ui: &mut egui::Ui) {
        let mut dismiss_error = false;
        let mut open_zone_info: Option<(String, String, bool)> = None;
        let modal_open = self.has_open_modal();
        let (error_banner, busy_label, status_message, zone_footer) = match self.active_account() {
            Some(acc) if acc.view_mode == AccountViewMode::Tokens => {
                let error = acc
                    .token_manager
                    .error
                    .clone()
                    .or_else(|| acc.error.clone());
                let busy = acc.busy_label.clone().or_else(|| {
                    if acc.token_manager.loading {
                        Some("Loading tokens...".to_owned())
                    } else if acc.token_manager.creating {
                        Some("Creating token...".to_owned())
                    } else {
                        None
                    }
                });
                let status = if acc.token_manager.permission_denied {
                    "Missing perm_manage_tokens permission".to_owned()
                } else if acc.token_manager.loaded {
                    format!("{} token(s)", acc.token_manager.tokens.len())
                } else {
                    acc.status_message.clone()
                };
                (error, busy, status, None)
            }
            Some(acc) => {
                let dom = acc.active_domain();
                let error = dom
                    .and_then(|d| d.error.clone())
                    .or_else(|| acc.error.clone());
                let busy = acc
                    .busy_label
                    .clone()
                    .or_else(|| dom.and_then(|d| d.busy_label.clone()));
                let status = if acc.is_connected()
                    && let Some(dom) = dom
                {
                    dom.status_message.clone()
                } else {
                    acc.status_message.clone()
                };
                let footer = dom.map(|d| {
                    (
                        acc.id.clone(),
                        d.name.clone(),
                        d.zone.as_ref().map(|z| z.minimum_ttl),
                        d.created.clone(),
                        d.published.clone(),
                        d.touched.clone(),
                        d.details.is_none() && !d.loading_details,
                    )
                });
                (error, busy, status, footer)
            }
            None => (None, None, "No account connected".to_owned(), None),
        };

        egui::Panel::bottom("bottom_bar").show(ui, |ui| {
            if let Some(err) = error_banner {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&err).color(color_deleted(ui)));
                    if ui.button("Dismiss").clicked() {
                        dismiss_error = true;
                    }
                });
                ui.separator();
            }

            ui.horizontal(|ui| {
                if let Some(busy) = busy_label {
                    ui.spinner();
                    ui.label(busy);
                } else {
                    ui.label(status_message);
                }

                if let Some((acc_id, dom_name, min_ttl, created, published, touched, needs_fetch)) =
                    zone_footer
                {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!modal_open, egui::Button::new("Info"))
                            .clicked()
                        {
                            open_zone_info = Some((acc_id, dom_name, needs_fetch));
                        }
                        if let Some(min_ttl) = min_ttl {
                            ui.separator();
                            ui.label(format!("Min TTL {min_ttl}s"));
                        }
                        let activity = published
                            .as_ref()
                            .map(|ts| ("Published", ts))
                            .or_else(|| touched.as_ref().map(|ts| ("Touched", ts)));
                        if let Some((kind, ts)) = activity {
                            let now = Timestamp::now_unix_secs();
                            ui.separator();
                            ui.label(RichText::new(format!("{kind} {}", ts.relative(now))).weak())
                                .on_hover_ui(|ui| {
                                    egui::Grid::new("zone_footer_ts_tooltip")
                                        .num_columns(2)
                                        .spacing([12.0, 2.0])
                                        .show(ui, |ui| {
                                            if let Some(c) = &created {
                                                ui.label(RichText::new("Created").weak());
                                                ui.monospace(&c.formatted);
                                                ui.end_row();
                                            }
                                            if let Some(p) = &published {
                                                ui.label(RichText::new("Published").weak());
                                                ui.monospace(&p.formatted);
                                                ui.end_row();
                                            }
                                            if let Some(t) = &touched {
                                                ui.label(RichText::new("Touched").weak());
                                                ui.monospace(&t.formatted);
                                                ui.end_row();
                                            }
                                        });
                                });
                        }
                    });
                }
            });
        });

        if let Some((acc_id, dom_name, needs_fetch)) = open_zone_info {
            self.show_zone_info_modal = true;
            if needs_fetch {
                self.request_fetch_domain_details(&acc_id, &dom_name);
            }
        }

        if dismiss_error && let Some(acc) = self.active_account_mut() {
            if acc.view_mode == AccountViewMode::Tokens && acc.token_manager.error.is_some() {
                acc.token_manager.error = None;
            } else if let Some(dom) = acc.active_domain_mut()
                && dom.error.is_some()
            {
                dom.error = None;
            } else {
                acc.error = None;
            }
        }
    }
}

fn token_display_name(entry: &TokenEntry) -> String {
    let trimmed = entry.draft.name.trim();
    if trimmed.is_empty() {
        "(unnamed)".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_tags_suffix(tags: &[String]) -> String {
    tags.iter()
        .map(|t| format!("#{t}"))
        .collect::<Vec<_>>()
        .join(" ")
}
