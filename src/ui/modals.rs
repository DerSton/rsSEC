use eframe::egui::{self, RichText};

use crate::model::{DiffOp, ValueDiffKind, ZoneState, diff_records};
use crate::state::DomainState;
use crate::ui::theme::{color_added, color_deleted, color_modified};

pub enum ReviewModalAction {
    None,
    Execute(Vec<DiffOp>),
    Cancel,
}

pub fn render_review_modal(ctx: &egui::Context, zone: &ZoneState, busy: bool) -> ReviewModalAction {
    if !busy && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return ReviewModalAction::Cancel;
    }

    let ops = zone.diff();
    if ops.is_empty() {
        return ReviewModalAction::Cancel;
    }

    let mut action = ReviewModalAction::None;

    egui::Window::new(format!("Apply Changes ({})", ops.len()))
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(600.0)
        .default_height(380.0)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height(300.0)
                .show(ui, |ui| {
                    for op in &ops {
                        ui.group(|ui| {
                            let header_color = match op {
                                DiffOp::Create { .. } => color_added(ui),
                                DiffOp::Update { .. } => color_modified(ui),
                                DiffOp::Delete { .. } => color_deleted(ui),
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{}  {}  {}",
                                    op.kind_label(),
                                    op.key().display_subname(),
                                    op.key().rtype
                                ))
                                .color(header_color)
                                .strong(),
                            );

                            match op {
                                DiffOp::Create { data, .. } => {
                                    ui.label(
                                        RichText::new(format!("TTL {}", data.ttl))
                                            .color(color_added(ui)),
                                    );
                                    for r in &data.records {
                                        ui.label(
                                            RichText::new(format!("+ {r}"))
                                                .monospace()
                                                .color(color_added(ui)),
                                        );
                                    }
                                }
                                DiffOp::Update { old, new, .. } => {
                                    if old.ttl != new.ttl {
                                        ui.label(
                                            RichText::new(format!(
                                                "TTL {} -> {}",
                                                old.ttl, new.ttl
                                            ))
                                            .color(color_modified(ui)),
                                        );
                                    } else {
                                        ui.label(format!("TTL {}", new.ttl));
                                    }

                                    for item in diff_records(Some(old), Some(new)) {
                                        match item.kind {
                                            ValueDiffKind::Removed => {
                                                ui.label(
                                                    RichText::new(format!("- {}", item.value))
                                                        .monospace()
                                                        .color(color_deleted(ui))
                                                        .strikethrough(),
                                                );
                                            }
                                            ValueDiffKind::Unchanged => {
                                                ui.monospace(format!("  {}", item.value));
                                            }
                                            ValueDiffKind::Added => {
                                                ui.label(
                                                    RichText::new(format!("+ {}", item.value))
                                                        .monospace()
                                                        .color(color_added(ui)),
                                                );
                                            }
                                        }
                                    }
                                }
                                DiffOp::Delete { old, .. } => {
                                    ui.label(
                                        RichText::new(format!("TTL {}", old.ttl))
                                            .color(color_deleted(ui)),
                                    );
                                    for r in &old.records {
                                        ui.label(
                                            RichText::new(format!("- {r}"))
                                                .monospace()
                                                .color(color_deleted(ui))
                                                .strikethrough(),
                                        );
                                    }
                                }
                            }
                        });
                        ui.add_space(4.0);
                    }
                });

            ui.separator();
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!busy, |ui| {
                    if ui.button("Execute").clicked() {
                        action = ReviewModalAction::Execute(ops.clone());
                    }
                    if ui.button("Cancel").clicked() {
                        action = ReviewModalAction::Cancel;
                    }
                });
            });
        });

    action
}

/// Returns `true` when the About modal should be closed.
pub fn render_about_modal(ctx: &egui::Context) -> bool {
    let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));

    egui::Window::new("About")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(360.0)
        .show(ctx, |ui| {
            ui.heading("rsSEC");
            let version = option_env!("APP_VERSION").unwrap_or("dev");
            ui.monospace(format!("{} {version}", env!("CARGO_PKG_NAME")));

            ui.add_space(6.0);
            ui.label(env!("CARGO_PKG_DESCRIPTION"));
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label("License:");
                ui.monospace(env!("CARGO_PKG_LICENSE"));
            });
            ui.horizontal(|ui| {
                ui.label("Repository:");
                ui.hyperlink(env!("CARGO_PKG_REPOSITORY"));
            });

            ui.separator();
            if ui.button("Close").clicked() {
                close = true;
            }
        });

    close
}

pub enum ZoneInfoAction {
    None,
    Refresh,
    Close,
}

pub fn render_zone_info_modal(ctx: &egui::Context, dom: &DomainState) -> ZoneInfoAction {
    let mut action = if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        ZoneInfoAction::Close
    } else {
        ZoneInfoAction::None
    };

    let created = dom.details.as_ref().map(|d| &d.created).or(dom.created.as_ref());
    let published = dom
        .details
        .as_ref()
        .and_then(|d| d.published.as_ref())
        .or(dom.published.as_ref());
    let touched = dom
        .details
        .as_ref()
        .and_then(|d| d.touched.as_ref())
        .or(dom.touched.as_ref());

    egui::Window::new(format!("Zone Info {}", dom.name))
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(580.0)
        .show(ctx, |ui| {
            egui::Grid::new("zone_info_grid")
                .num_columns(2)
                .spacing([16.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Domain").weak());
                    ui.monospace(&dom.name);
                    ui.end_row();

                    ui.label(RichText::new("Min TTL").weak());
                    ui.monospace(format!("{}s", dom.minimum_ttl));
                    ui.end_row();

                    if let Some(ts) = created {
                        ui.label(RichText::new("Created").weak());
                        ui.monospace(&ts.formatted);
                        ui.end_row();
                    }
                    if let Some(ts) = published {
                        ui.label(RichText::new("Published").weak());
                        ui.monospace(&ts.formatted);
                        ui.end_row();
                    }
                    if let Some(ts) = touched {
                        ui.label(RichText::new("Touched").weak());
                        ui.monospace(&ts.formatted);
                        ui.end_row();
                    }
                });

            ui.add_space(8.0);
            ui.strong("DNSSEC");
            ui.separator();

            if dom.loading_details {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Loading...");
                });
            } else if let Some(err) = &dom.details_error {
                ui.label(RichText::new(err).color(color_deleted(ui)));
            } else if let Some(details) = &dom.details {
                if details.keys.is_empty() {
                    ui.label(RichText::new("No DNSSEC keys").weak());
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(260.0)
                        .show(ui, |ui| {
                            for (idx, key) in details.keys.iter().enumerate() {
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    let kind = if key.managed { "Managed" } else { "Custom" };
                                    ui.label(RichText::new(kind).strong());

                                    for ds in &key.ds {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new("DS").weak());
                                            let mut ro = ds.as_str();
                                            ui.add(
                                                egui::TextEdit::singleline(&mut ro)
                                                    .code_editor()
                                                    .desired_width(
                                                        (ui.available_width() - 60.0).max(120.0),
                                                    ),
                                            );
                                            if ui.button("Copy").clicked() {
                                                ctx.copy_text(ds.clone());
                                            }
                                        });
                                    }

                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("DNSKEY").weak());
                                        let mut ro = key.dnskey.as_str();
                                        ui.add(
                                            egui::TextEdit::singleline(&mut ro)
                                                .code_editor()
                                                .desired_width(
                                                    (ui.available_width() - 60.0).max(120.0),
                                                ),
                                        );
                                        if ui.button("Copy").clicked() {
                                            ctx.copy_text(key.dnskey.clone());
                                        }
                                    });
                                });
                                if idx + 1 < details.keys.len() {
                                    ui.add_space(4.0);
                                }
                            }
                        });
                }
            }

            ui.add_space(6.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!dom.loading_details, egui::Button::new("Refresh"))
                    .clicked()
                {
                    action = ZoneInfoAction::Refresh;
                }
                if ui.button("Close").clicked() {
                    action = ZoneInfoAction::Close;
                }
            });
        });

    action
}
