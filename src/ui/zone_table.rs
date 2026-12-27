use std::collections::BTreeSet;

use eframe::egui::{self, RichText, Stroke, Ui};

use crate::model::{RowStatus, RrsetKey, Timestamp, ValueDiffKind, ZoneRow, ZoneSort};
use crate::state::DomainState;
use crate::ui::editor_modal::RecordEditorModal;
use crate::ui::theme::{color_added, color_deleted, color_modified, status_color};

pub fn render_filter_bar(
    ui: &mut Ui,
    dom: &mut DomainState,
    available_types: &[String],
    default_ttl: u32,
    blocked: bool,
) -> Option<RecordEditorModal> {
    let mut new_editor = None;

    ui.add_enabled_ui(!blocked, |ui| {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut dom.search_query)
                    .hint_text("Search")
                    .desired_width(240.0),
            );

            egui::ComboBox::from_id_salt("type_filter")
                .selected_text(&dom.type_filter)
                .width(115.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut dom.type_filter, "All".to_owned(), "All");
                    for rtype in available_types {
                        ui.selectable_value(&mut dom.type_filter, rtype.clone(), rtype);
                    }
                });

            egui::ComboBox::from_id_salt("zone_sort")
                .selected_text(dom.sort.label())
                .width(95.0)
                .show_ui(ui, |ui| {
                    for sort in ZoneSort::ALL {
                        ui.selectable_value(&mut dom.sort, sort, sort.label());
                    }
                });

            ui.checkbox(&mut dom.changes_only, "Modified only");

            let has_active_filter =
                !dom.search_query.is_empty() || dom.type_filter != "All" || dom.changes_only;
            if has_active_filter && ui.button("Reset").clicked() {
                dom.search_query.clear();
                dom.type_filter = "All".to_owned();
                dom.changes_only = false;
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("New Record").clicked() {
                    let initial_type =
                        (dom.type_filter != "All").then_some(dom.type_filter.as_str());
                    new_editor = Some(RecordEditorModal::new_empty(default_ttl, initial_type));
                }
            });
        });
    });

    new_editor
}

pub fn render_bulk_bar(ui: &mut Ui, dom: &mut DomainState, blocked: bool) {
    ui.add_enabled_ui(!blocked, |ui| {
        ui.horizontal(|ui| {
            ui.strong(format!("{} selected", dom.selected_keys.len()));
            ui.separator();

            ui.label("TTL");
            let resp =
                ui.add(egui::TextEdit::singleline(&mut dom.bulk_ttl_input).desired_width(78.0));
            let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

            if ui.button("Set TTL").clicked() || enter_pressed {
                match dom.bulk_ttl_input.trim().parse::<u32>() {
                    Ok(ttl) => {
                        if let Some(zone) = &mut dom.zone {
                            match zone.set_ttl_bulk(&dom.selected_keys, ttl) {
                                Ok(_) => dom.error = None,
                                Err(err) => dom.error = Some(err),
                            }
                        }
                    }
                    Err(_) => {
                        dom.error = Some("Invalid bulk TTL.".to_owned());
                    }
                }
            }

            ui.separator();
            if ui.button("Delete Selected").clicked()
                && let Some(zone) = &mut dom.zone
            {
                zone.delete_bulk_local(&dom.selected_keys);
            }
            if ui.button("Revert Selected").clicked()
                && let Some(zone) = &mut dom.zone
            {
                zone.revert_bulk(&dom.selected_keys);
            }

            if ui.button("Clear Selection").clicked() {
                dom.selected_keys.clear();
            }
        });
    });
}

#[derive(Default)]
pub struct TableActions {
    pub edit_row: Option<ZoneRow>,
    pub delete_key: Option<RrsetKey>,
    pub revert_key: Option<RrsetKey>,
}

pub fn render_zone_table(
    ui: &mut Ui,
    rows: &[ZoneRow],
    selected_keys: &mut BTreeSet<RrsetKey>,
    busy: bool,
) -> TableActions {
    let mut actions = TableActions::default();
    let now_secs = Timestamp::now_unix_secs();

    render_select_all_bar(ui, rows, selected_keys);
    ui.add_space(4.0);

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let card_min_width = (ui.available_width() - 16.0).max(200.0);

            for row in rows {
                let border_color = status_color(ui, row.status);
                let mut frame = egui::Frame::group(ui.style());
                if row.status.is_changed() {
                    frame = frame.stroke(Stroke::new(1.0, border_color));
                }

                frame.show(ui, |ui| {
                    ui.set_min_width(card_min_width);
                    render_card_header(ui, row, selected_keys, busy, now_secs, &mut actions);
                    ui.separator();
                    render_card_records(ui, row);
                });

                ui.add_space(6.0);
            }
        });

    actions
}

fn render_select_all_bar(ui: &mut Ui, rows: &[ZoneRow], selected_keys: &mut BTreeSet<RrsetKey>) {
    let all_selected = !rows.is_empty() && rows.iter().all(|r| selected_keys.contains(&r.key));
    let mut toggle_all = all_selected;

    ui.horizontal(|ui| {
        if ui
            .checkbox(&mut toggle_all, format!("Select all ({})", rows.len()))
            .changed()
        {
            for row in rows {
                if toggle_all {
                    selected_keys.insert(row.key.clone());
                } else {
                    selected_keys.remove(&row.key);
                }
            }
        }
    });
}

fn render_card_header(
    ui: &mut Ui,
    row: &ZoneRow,
    selected_keys: &mut BTreeSet<RrsetKey>,
    busy: bool,
    now_secs: i64,
    actions: &mut TableActions,
) {
    ui.horizontal(|ui| {
        let mut is_selected = selected_keys.contains(&row.key);
        if ui.checkbox(&mut is_selected, "").changed() {
            if is_selected {
                selected_keys.insert(row.key.clone());
            } else {
                selected_keys.remove(&row.key);
            }
        }

        let sub_resp = ui.label(style_key_text(ui, row.key.display_subname(), row.status));
        if let Some(meta) = &row.meta {
            sub_resp.on_hover_ui(|ui| {
                render_meta_tooltip(ui, meta);
            });
        }
        ui.separator();
        ui.label(style_key_text(ui, &row.key.rtype, row.status));
        ui.separator();
        render_ttl_label(ui, row);
        ui.separator();

        let status_text = RichText::new(row.status.label()).color(status_color(ui, row.status));
        if row.status.is_changed() {
            ui.label(status_text.strong());
        } else {
            ui.label(status_text);
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_enabled_ui(!busy, |ui| {
                let can_delete = row.status != RowStatus::Deleted;
                if ui
                    .add_enabled(can_delete, egui::Button::new("Delete"))
                    .clicked()
                {
                    actions.delete_key = Some(row.key.clone());
                }
                if ui.button("Edit").clicked() {
                    actions.edit_row = Some(row.clone());
                }
                if row.status.is_changed() && ui.button("Revert").clicked() {
                    actions.revert_key = Some(row.key.clone());
                }
            });

            if let Some(meta) = &row.meta {
                ui.add_space(6.0);
                let age = meta.last_activity().relative(now_secs);
                ui.label(RichText::new(age).weak()).on_hover_ui(|ui| {
                    render_meta_tooltip(ui, meta);
                });
            }
        });
    });
}

fn render_meta_tooltip(ui: &mut Ui, meta: &crate::model::RrsetMeta) {
    egui::Grid::new("rrset_meta_tooltip")
        .num_columns(2)
        .spacing([12.0, 2.0])
        .show(ui, |ui| {
            ui.label(RichText::new("FQDN").weak());
            ui.monospace(&meta.name);
            ui.end_row();
            ui.label(RichText::new("Created").weak());
            ui.monospace(&meta.created.formatted);
            ui.end_row();
            if let Some(touched) = &meta.touched {
                ui.label(RichText::new("Touched").weak());
                ui.monospace(&touched.formatted);
                ui.end_row();
            }
        });
}

fn style_key_text(ui: &Ui, text: &str, status: RowStatus) -> RichText {
    let mut rich = RichText::new(text).monospace().strong();
    match status {
        RowStatus::Added => rich = rich.color(color_added(ui)),
        RowStatus::Deleted => rich = rich.color(color_deleted(ui)).strikethrough(),
        RowStatus::Synced | RowStatus::Modified => {}
    }
    rich
}

fn render_ttl_label(ui: &mut Ui, row: &ZoneRow) {
    match (&row.remote, &row.local) {
        (Some(rem), Some(loc)) if rem.ttl != loc.ttl => {
            ui.label(
                RichText::new(format!("TTL {} -> {}", rem.ttl, loc.ttl))
                    .monospace()
                    .color(color_modified(ui))
                    .strong(),
            );
        }
        (None, Some(loc)) => {
            ui.label(
                RichText::new(format!("TTL {}", loc.ttl))
                    .monospace()
                    .color(color_added(ui)),
            );
        }
        (Some(rem), None) => {
            ui.label(
                RichText::new(format!("TTL {}", rem.ttl))
                    .monospace()
                    .color(color_deleted(ui))
                    .strikethrough(),
            );
        }
        (_, Some(loc)) => {
            ui.monospace(format!("TTL {}", loc.ttl));
        }
        (None, None) => {}
    }
}

fn render_card_records(ui: &mut Ui, row: &ZoneRow) {
    ui.vertical(|ui| {
        for item in row.record_diffs() {
            match item.kind {
                ValueDiffKind::Unchanged => {
                    ui.monospace(&item.value);
                }
                ValueDiffKind::Added => {
                    ui.label(
                        RichText::new(format!("+ {}", item.value))
                            .monospace()
                            .color(color_added(ui)),
                    );
                }
                ValueDiffKind::Removed => {
                    ui.label(
                        RichText::new(format!("- {}", item.value))
                            .monospace()
                            .color(color_deleted(ui))
                            .strikethrough(),
                    );
                }
            }
        }
    });
}
