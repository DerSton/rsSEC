use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use eframe::egui::{self, RichText};

use crate::model::ZoneState;
use crate::ui::theme::{color_added, color_deleted, color_modified};
use crate::zonefile::{ExportSource, ImportMode, ParsedZone, format_zonefile, parse_zonefile};

type SaveResult = Result<Option<PathBuf>, String>;

pub struct ExportZoneModal {
    pub domain: String,
    pub source: ExportSource,
    pub content: String,
    pub status: Option<String>,
    pub error: Option<String>,
    save_rx: Option<Receiver<SaveResult>>,
}

impl ExportZoneModal {
    pub fn from_zone(zone: &ZoneState) -> Self {
        let source = ExportSource::Local;
        let content = format_zonefile(zone, source);
        Self {
            domain: zone.domain.clone(),
            source,
            content,
            status: None,
            error: None,
            save_rx: None,
        }
    }

    fn set_source(&mut self, zone: &ZoneState, source: ExportSource) {
        if self.source != source {
            self.source = source;
            self.content = format_zonefile(zone, source);
            self.status = None;
            self.error = None;
        }
    }

    fn poll_save_result(&mut self) {
        let Some(rx) = &self.save_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(Ok(Some(path))) => {
                self.save_rx = None;
                self.status = Some(format!("Saved: {}", path.display()));
                self.error = None;
            }
            Ok(Ok(None)) => {
                self.save_rx = None;
            }
            Ok(Err(err)) => {
                self.save_rx = None;
                self.error = Some(err);
                self.status = None;
            }
            Err(TryRecvError::Disconnected) => {
                self.save_rx = None;
            }
            Err(TryRecvError::Empty) => {}
        }
    }

    fn start_save(&mut self, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let domain = self.domain.clone();
        let content = self.content.clone();
        let ctx = ctx.clone();

        self.save_rx = Some(rx);
        self.status = None;
        self.error = None;

        thread::spawn(move || {
            let picked = rfd::FileDialog::new()
                .set_file_name(format!("{domain}.zone"))
                .add_filter("DNS Zonefile", &["zone", "txt", "db"])
                .save_file();

            let res = match picked {
                Some(path) => std::fs::write(&path, &content)
                    .map(|()| Some(path))
                    .map_err(|e| format!("Write failed: {e}")),
                None => Ok(None),
            };

            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }
}

/// Returns `true` when the export modal should be closed.
pub fn render_export_zone_modal(
    ctx: &egui::Context,
    modal: &mut ExportZoneModal,
    zone: &ZoneState,
) -> bool {
    modal.poll_save_result();

    let saving = modal.save_rx.is_some();
    let mut close = !saving && ctx.input(|i| i.key_pressed(egui::Key::Escape));

    egui::Window::new(format!("Export {}", modal.domain))
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(680.0)
        .default_height(460.0)
        .show(ctx, |ui| {
            if zone.is_dirty() {
                ui.add_enabled_ui(!saving, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Source:");
                        if ui
                            .selectable_label(modal.source == ExportSource::Local, "Local")
                            .clicked()
                        {
                            modal.set_source(zone, ExportSource::Local);
                        }
                        if ui
                            .selectable_label(modal.source == ExportSource::Remote, "Cloud")
                            .clicked()
                        {
                            modal.set_source(zone, ExportSource::Remote);
                        }
                    });
                });
                ui.add_space(4.0);
            }

            egui::ScrollArea::both()
                .max_height(320.0)
                .show(ui, |ui| {
                    let mut preview = modal.content.as_str();
                    ui.add(
                        egui::TextEdit::multiline(&mut preview)
                            .code_editor()
                            .desired_width(f32::INFINITY),
                    );
                });

            if saving {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Saving...");
                });
            } else if let Some(err) = &modal.error {
                ui.add_space(4.0);
                ui.label(RichText::new(err).color(color_deleted(ui)));
            } else if let Some(status) = &modal.status {
                ui.add_space(4.0);
                ui.label(RichText::new(status).color(color_added(ui)));
            }

            ui.add_space(6.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Copy").clicked() {
                    ctx.copy_text(modal.content.clone());
                    modal.status = Some("Copied.".to_owned());
                    modal.error = None;
                }
                if ui
                    .add_enabled(!saving, egui::Button::new("Save"))
                    .clicked()
                {
                    modal.start_save(ctx);
                }
                if ui
                    .add_enabled(!saving, egui::Button::new("Close"))
                    .clicked()
                {
                    close = true;
                }
            });
        });

    close
}

pub enum ImportOutcome {
    KeepOpen,
    Apply(ParsedZone, ImportMode),
    Cancelled,
}

type LoadResult = Result<Option<String>, String>;

pub struct ImportZoneModal {
    pub domain: String,
    pub input: String,
    pub mode: ImportMode,
    parsed: Option<Result<ParsedZone, String>>,
    file_error: Option<String>,
    load_rx: Option<Receiver<LoadResult>>,
}

impl ImportZoneModal {
    pub fn new(domain: String) -> Self {
        Self {
            domain,
            input: String::new(),
            mode: ImportMode::Merge,
            parsed: None,
            file_error: None,
            load_rx: None,
        }
    }

    fn reparse(&mut self, zone: &ZoneState) {
        if self.input.trim().is_empty() {
            self.parsed = None;
        } else {
            self.parsed = Some(parse_zonefile(&self.input, &zone.domain, zone.minimum_ttl));
        }
    }

    fn poll_load_result(&mut self, zone: &ZoneState) {
        let Some(rx) = &self.load_rx else {
            return;
        };

        match rx.try_recv() {
            Ok(Ok(Some(contents))) => {
                self.load_rx = None;
                self.input = contents;
                self.file_error = None;
                self.reparse(zone);
            }
            Ok(Ok(None)) => {
                self.load_rx = None;
            }
            Ok(Err(err)) => {
                self.load_rx = None;
                self.file_error = Some(err);
            }
            Err(TryRecvError::Disconnected) => {
                self.load_rx = None;
            }
            Err(TryRecvError::Empty) => {}
        }
    }

    fn start_open_file(&mut self, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();

        self.load_rx = Some(rx);
        self.file_error = None;

        thread::spawn(move || {
            let picked = rfd::FileDialog::new()
                .add_filter("DNS Zonefile", &["zone", "txt", "db"])
                .pick_file();

            let res = match picked {
                Some(path) => std::fs::read_to_string(&path)
                    .map(Some)
                    .map_err(|e| format!("Read failed: {e}")),
                None => Ok(None),
            };

            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }
}

pub fn render_import_zone_modal(
    ctx: &egui::Context,
    modal: &mut ImportZoneModal,
    zone: &ZoneState,
) -> ImportOutcome {
    modal.poll_load_result(zone);

    let loading = modal.load_rx.is_some();
    let mut outcome = if !loading && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        ImportOutcome::Cancelled
    } else {
        ImportOutcome::KeepOpen
    };

    let mut apply_clicked = false;

    egui::Window::new(format!("Import {}", modal.domain))
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(680.0)
        .default_height(460.0)
        .show(ctx, |ui| {
            ui.add_enabled_ui(!loading, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Open File").clicked() {
                        modal.start_open_file(ctx);
                    }
                    ui.separator();
                    ui.label("Mode:");
                    if ui
                        .selectable_label(modal.mode == ImportMode::Merge, "Merge")
                        .clicked()
                    {
                        modal.mode = ImportMode::Merge;
                    }
                    if ui
                        .selectable_label(modal.mode == ImportMode::Replace, "Replace")
                        .clicked()
                    {
                        modal.mode = ImportMode::Replace;
                    }
                });
            });

            ui.add_space(4.0);

            egui::ScrollArea::both()
                .max_height(280.0)
                .show(ui, |ui| {
                    let resp = ui.add_enabled(
                        !loading,
                        egui::TextEdit::multiline(&mut modal.input)
                            .code_editor()
                            .hint_text("Paste zonefile or open file")
                            .desired_width(f32::INFINITY),
                    );
                    if resp.changed() {
                        modal.file_error = None;
                        modal.reparse(zone);
                    }
                });

            ui.add_space(4.0);

            if loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Opening...");
                });
            } else if let Some(err) = &modal.file_error {
                ui.label(RichText::new(err).color(color_deleted(ui)));
            } else if let Some(result) = &modal.parsed {
                match result {
                    Ok(parsed) => {
                        let summary = if parsed.skipped > 0 {
                            format!(
                                "{} RRsets, {} records, {} skipped",
                                parsed.rrsets.len(),
                                parsed.record_count,
                                parsed.skipped
                            )
                        } else {
                            format!(
                                "{} RRsets, {} records",
                                parsed.rrsets.len(),
                                parsed.record_count
                            )
                        };
                        let color = if parsed.rrsets.is_empty() {
                            ui.visuals().text_color()
                        } else {
                            color_added(ui)
                        };
                        ui.label(RichText::new(summary).color(color));
                        for warning in &parsed.warnings {
                            ui.label(RichText::new(warning).color(color_modified(ui)));
                        }
                    }
                    Err(err) => {
                        ui.label(RichText::new(err).color(color_deleted(ui)));
                    }
                }
            }

            let can_import =
                !loading && matches!(&modal.parsed, Some(Ok(p)) if !p.rrsets.is_empty());

            ui.add_space(6.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(can_import, egui::Button::new("Import"))
                    .clicked()
                {
                    apply_clicked = true;
                }
                if ui
                    .add_enabled(!loading, egui::Button::new("Cancel"))
                    .clicked()
                {
                    outcome = ImportOutcome::Cancelled;
                }
            });
        });

    if apply_clicked && let Some(Ok(parsed)) = modal.parsed.take() {
        return ImportOutcome::Apply(parsed, modal.mode);
    }

    outcome
}
