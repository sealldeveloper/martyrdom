use super::{DataSourceRecord, JobRecord, TechniqueSummary, coverage::SourceCoverage, theme};
use eframe::egui::{self, Button, ScrollArea, Ui};
use std::collections::{BTreeMap, HashSet};

pub mod module {
    pub const MEMORY: &str = "org.martyrdom.volatility";
    pub const FIREFOX: &str = "org.martyrdom.browser.firefox";
    pub const CHROMIUM: &str = "org.martyrdom.browser.chromium";
    pub const ELECTRON: &str = "org.martyrdom.chat.electron-secrets";
    pub const ZOOM: &str = "org.martyrdom.chat.zoom-native-db";
    pub const DROPBOX_DBX: &str = "org.martyrdom.cloud.dropbox-dbx-recovery";
    pub const AES: &str = "org.martyrdom.crypto.aes-recovery";
    pub const DPAPI: &str = "org.martyrdom.windows.dpapi-masterkeys";
    pub const WIFI: &str = "org.martyrdom.windows.wifi-recovery";
    pub const WIREGUARD: &str = "org.martyrdom.windows.wireguard-recovery";
    pub const CREDENTIALS: &str = "org.martyrdom.windows.credential-recovery";
    pub const KEEPASS: &str = "org.martyrdom.password.keepass-recovery";
    pub const KEYCHAIN: &str = "org.martyrdom.macos.keychain";
    pub const ANDROID: &str = "org.martyrdom.android.adb-backup-recovery";
    pub const IOS: &str = "org.martyrdom.ios.backup-recovery";
    pub const EFS: &str = "org.martyrdom.windows.efs-recovery";
    pub const ACCOUNTS: &str = "org.martyrdom.windows.account-secrets";
    pub const WINSCP_RECOVERY: &str = "org.martyrdom.remote.winscp-recovery";
    pub const MREMOTENG_RECOVERY: &str = "org.martyrdom.remote.mremoteng-recovery";
    pub const RCLONE_RECOVERY: &str = "org.martyrdom.cloud.rclone-recovery";
    pub const TELEGRAM_TDATA_RECOVERY: &str = "org.martyrdom.chat.telegram-tdata-recovery";
    pub const WHATSAPP_CRYPT_RECOVERY: &str = "org.martyrdom.chat.whatsapp-crypt-recovery";
    pub const ARCHIVE_PASSWORD_RECOVERY: &str = "org.martyrdom.archive.password-recovery";
    pub const DOCUMENT_PASSWORD_RECOVERY: &str = "org.martyrdom.document.password-recovery";
    pub const POWERSHELL_CREDENTIAL_RECOVERY: &str =
        "org.martyrdom.windows.powershell-credential-recovery";
    pub const PWSAFE_RECOVERY: &str = "org.martyrdom.password.pwsafe-recovery";
    pub const BITWARDEN_RECOVERY: &str = "org.martyrdom.password.bitwarden-recovery";
    pub const ONEPASSWORD_RECOVERY: &str = "org.martyrdom.password.onepassword-recovery";
    pub const WALLET_VAULT_RECOVERY: &str = "org.martyrdom.crypto.wallet-vault-recovery";
    pub const ONEDRIVE_ODL_RECOVERY: &str = "org.martyrdom.cloud.onedrive-odl-recovery";
    pub const RDCMAN_RECOVERY: &str = "org.martyrdom.remote.rdcman-recovery";
    pub const FILEZILLA_RECOVERY: &str = "org.martyrdom.remote.filezilla-recovery";
    pub const CLI_CREDENTIALS_RECOVERY: &str = "org.martyrdom.cloud.cli-credentials";
    pub const DEFENDER_QUARANTINE: &str = "org.martyrdom.windows.defender-quarantine";
    pub const PDF_PASSWORD_RECOVERY: &str = "org.martyrdom.document.pdf-password-recovery";
    pub const SEVENZIP_PASSWORD_RECOVERY: &str = "org.martyrdom.archive.sevenzip-recovery";
    pub const DB_CLIENT_CREDENTIALS: &str = "org.martyrdom.db.client-credentials";
    pub const SSH_PGP_KEYS: &str = "org.martyrdom.crypto.ssh-pgp-keys";
    pub const VOLUME_HEADERS: &str = "org.martyrdom.crypto.volume-headers";
    pub const APPLE_NOTES_RECOVERY: &str = "org.martyrdom.apple.notes-recovery";
    pub const AI_IDE_ARTIFACTS: &str = "org.martyrdom.ai.ide-artifacts";
    pub const AUTHENTICATOR_BACKUP_RECOVERY: &str = "org.martyrdom.auth.backup-recovery";
    pub const PASSWORD_MANAGERS_TIER2_RECOVERY: &str =
        "org.martyrdom.password.managers-tier2-recovery";
    pub const DESKTOP_CRYPTO_WALLETS: &str = "org.martyrdom.crypto.desktop-wallets";
    pub const CLOUD_VAULT_RECOVERY: &str = "org.martyrdom.cloud.vault-recovery";
    pub const BACKUP_CONTAINER_RECOVERY: &str =
        "org.martyrdom.archive.backup-container-recovery";
    pub const APPLE_DMG_RECOVERY: &str = "org.martyrdom.apple.dmg-recovery";
    pub const MAIL_CREDENTIALS_RECOVERY: &str = "org.martyrdom.mail.credentials-recovery";
    pub const ENCRYPTED_NOTES_RECOVERY: &str = "org.martyrdom.notes.encrypted-recovery";
    pub const TERMINAL_SFTP_RECOVERY: &str = "org.martyrdom.remote.terminal-sftp-recovery";
    pub const DEVOPS_SECRETS_RECOVERY: &str = "org.martyrdom.dev.devops-secrets-recovery";
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Choice {
    #[default]
    Defaults,
    Missing,
    Compatible,
    Custom,
}

struct CachedCoverage {
    source_case_id: String,
    source_id: String,
    source_kind: String,
    catalog_len: usize,
    jobs_ptr: usize,
    jobs_len: usize,
    missing: Vec<String>,
    caption: String,
}

#[derive(Default)]
pub struct Picker {
    pub expanded: bool,
    choice: Choice,
    query: String,
    category: Option<String>,
    selected_only: bool,
    pub focus: String,
    pub pending: Vec<&'static str>,
    pub reviewing: bool,
    coverage_cache: Option<CachedCoverage>,
}

fn contains_ignore_case(
    haystack: &str,
    needle: &str,
    needle_non_ascii_lower: Option<&str>,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    if let Some(lower) = needle_non_ascii_lower {
        haystack.to_lowercase().contains(lower)
    } else {
        haystack
            .as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    }
}

fn set(ids: &mut Vec<String>, id: &str, enabled: bool) {
    if !enabled {
        ids.retain(|item| item != id);
    } else if !ids.iter().any(|item| item == id) {
        ids.push(id.to_owned());
    }
}

impl Picker {
    pub fn configure_next(&mut self) {
        if let Some(id) = self.pending.first() {
            self.focus = id.to_string();
            self.reviewing = true;
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        source: &DataSourceRecord,
        catalog: &[TechniqueSummary],
        jobs: Option<&[JobRecord]>,
        ids: &mut Vec<String>,
    ) -> (bool, Option<egui::Rect>) {
        let custom = self.choice != Choice::Defaults;
        if self.reviewing {
            ui.horizontal_wrapped(|ui| {
                if ui.button("Back to selection").clicked() {
                    self.reviewing = false;
                }
                if self.pending.is_empty() {
                    ui.strong("Configuration complete. Start analysis when ready.");
                } else {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        format!("{} still need configuration", self.pending.len()),
                    );
                }
            });
            ui.horizontal_wrapped(|ui| {
                for &id in &self.pending {
                    let name = catalog
                        .iter()
                        .find(|t| t.id == id)
                        .map_or(id, |t| t.name.as_str());
                    ui.selectable_value(&mut self.focus, id.to_owned(), name);
                }
            });
            ui.separator();
            let h = (ui.ctx().content_rect().height() - 340.).clamp(200., 425.);
            return (
                custom,
                Some(ui.allocate_space(egui::vec2(ui.available_width(), h)).1),
            );
        }
        let items: Vec<_> = catalog
            .iter()
            .filter(|t| t.supported_source_kinds.contains(&source.kind))
            .collect();
        if !self.expanded {
            if let Some(j) = jobs {
                let jobs_ptr = j.as_ptr() as usize;
                let jobs_len = j.len();
                let cache_hit = self.coverage_cache.as_ref().is_some_and(|c| {
                    c.source_case_id == source.case_id
                        && c.source_id == source.id
                        && c.source_kind == source.kind
                        && c.catalog_len == catalog.len()
                        && c.jobs_ptr == jobs_ptr
                        && c.jobs_len == jobs_len
                });
                if !cache_hit {
                    let cov = SourceCoverage::new(source, catalog, j);
                    let caption = cov.caption();
                    let missing = cov.missing.into_iter().map(str::to_owned).collect();
                    self.coverage_cache = Some(CachedCoverage {
                        source_case_id: source.case_id.clone(),
                        source_id: source.id.clone(),
                        source_kind: source.kind.clone(),
                        catalog_len: catalog.len(),
                        jobs_ptr,
                        jobs_len,
                        missing,
                        caption,
                    });
                }
            } else {
                self.coverage_cache = None;
            }
            ui.strong("Which techniques should run?");
            let default_count = items.iter().filter(|t| t.enabled_by_default).count();
            let missing = self.coverage_cache.as_ref().map(|c| c.missing.len());
            let help = match missing {
                None => "Refresh the case to load coverage.",
                Some(0) => "No gaps. Active and skipped techniques are excluded.",
                _ => "Never run, outdated, failed or cancelled.",
            };
            for (choice, title, hint, count) in [
                (
                    Choice::Defaults,
                    "Source defaults",
                    "Use the standard selection for this source type.",
                    Some(default_count),
                ),
                (Choice::Missing, "Missing techniques", help, missing),
                (
                    Choice::Compatible,
                    "All compatible",
                    "Run every technique supported by this source.",
                    Some(items.len()),
                ),
                (
                    Choice::Custom,
                    "Custom selection",
                    "Browse categories and choose individual techniques.",
                    None,
                ),
            ] {
                let active = self.choice == choice;
                let enabled = choice == Choice::Custom || count.unwrap_or(0) > 0;
                let frame = egui::Frame::new()
                    .inner_margin(10)
                    .corner_radius(5)
                    .fill(if active {
                        theme::SELECTED
                    } else {
                        theme::SURFACE
                    })
                    .stroke((
                        1.,
                        if active {
                            theme::ACCENT
                        } else {
                            theme::BORDER
                        },
                    ));
                let row = frame.show(ui, |ui| {
                    ui.add_enabled_ui(enabled, |ui| {
                        ui.horizontal(|ui| {
                            let click = ui
                                .radio(active, egui::RichText::new(title).strong())
                                .clicked();
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.colored_label(
                                    theme::ACCENT,
                                    count.map_or_else(
                                        || {
                                            if choice == Choice::Custom {
                                                ">".to_owned()
                                            } else {
                                                String::new()
                                            }
                                        },
                                        |n| n.to_string(),
                                    ),
                                );
                                ui.add(egui::Label::new(hint).truncate())
                                    .on_hover_text(hint);
                            });
                            click
                        })
                        .inner
                    })
                    .inner
                });
                let hit = row.response.interact(egui::Sense::click());
                if enabled && hit.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if enabled && (hit.clicked() || row.inner) {
                    match choice {
                        Choice::Defaults => ids.clear(),
                        Choice::Missing => {
                            if let Some(c) = &self.coverage_cache {
                                *ids = c.missing.clone();
                            }
                        }
                        Choice::Compatible => {
                            *ids = items.iter().map(|t| t.id.clone()).collect();
                        }
                        Choice::Custom => {
                            if self.choice == Choice::Defaults {
                                *ids = items
                                    .iter()
                                    .filter(|t| t.enabled_by_default)
                                    .map(|t| t.id.clone())
                                    .collect();
                            }
                            self.expanded = true;
                        }
                    }
                    self.choice = choice;
                }
            }
            if let Some(c) = &self.coverage_cache {
                ui.weak(&c.caption);
            }
        } else {
            return (true, self.workbench(ui, &items, ids));
        }
        (self.choice != Choice::Defaults, None)
    }

    fn workbench(
        &mut self,
        ui: &mut Ui,
        items: &[&TechniqueSummary],
        ids: &mut Vec<String>,
    ) -> Option<egui::Rect> {
        let mut groups = BTreeMap::new();
        for t in items {
            *groups.entry(&t.category).or_insert(0usize) += 1;
        }
        let width = ui.available_width();
        let compact = width < 940.;
        let stacked = width < 670.;
        let height = (ui.ctx().content_rect().height() - 340.).clamp(160., 395.);
        let panel_width = (width * 0.44).clamp(340., 470.);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Back to presets").clicked() {
                self.expanded = false;
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .desired_width(230.)
                    .hint_text("Search techniques"),
            );
            ui.checkbox(&mut self.selected_only, "Selected only");
            if compact {
                egui::ComboBox::from_id_salt("analysis-category")
                    .selected_text(self.category.as_deref().unwrap_or("All compatible"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.category, None, "All compatible");
                        for name in groups.keys() {
                            ui.selectable_value(
                                &mut self.category,
                                Some((*name).clone()),
                                name.as_str(),
                            );
                        }
                    });
            }
        });
        ui.separator();
        let mut detail = None;
        ui.horizontal_top(|ui| {
            if !compact {
                ui.vertical(|ui| {
                    ui.set_width(175.);
                    ui.strong("Categories");
                    ScrollArea::vertical()
                        .id_salt("categories")
                        .max_height(height)
                        .show(ui, |ui| {
                            ui.selectable_value(
                                &mut self.category,
                                None,
                                format!("All compatible  {}", items.len()),
                            );
                            for (name, count) in groups {
                                if ui
                                    .add(
                                        Button::selectable(
                                            self.category.as_ref() == Some(name),
                                            format!("{name}  {count}"),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(name)
                                    .clicked()
                                {
                                    self.category = Some(name.clone());
                                }
                            }
                        });
                });
                ui.separator();
            }
            ui.vertical(|ui| {
                ui.set_width(if stacked {
                    width
                } else {
                    width - panel_width - if compact { 26. } else { 220. }
                });
                let q = self.query.trim();
                let q_non_ascii_lower = (!q.is_empty() && !q.is_ascii()).then(|| q.to_lowercase());
                let visible: Vec<_> = {
                    let selected_set: Option<HashSet<&str>> = self
                        .selected_only
                        .then(|| ids.iter().map(String::as_str).collect());
                    items
                        .iter()
                        .copied()
                        .filter(|t| {
                            self.category.as_ref().is_none_or(|c| c == &t.category)
                                && selected_set
                                    .as_ref()
                                    .is_none_or(|set| set.contains(t.id.as_str()))
                                && (q.is_empty()
                                    || contains_ignore_case(&t.name, q, q_non_ascii_lower.as_deref())
                                    || contains_ignore_case(&t.id, q, q_non_ascii_lower.as_deref()))
                        })
                        .collect()
                };
                ui.horizontal_wrapped(|ui| {
                    ui.strong(format!("{} techniques", visible.len()));
                    if ui.link("Select visible").clicked() {
                        let to_add: Vec<String> = {
                            let existing: HashSet<&str> = ids.iter().map(String::as_str).collect();
                            visible
                                .iter()
                                .filter(|t| !existing.contains(t.id.as_str()))
                                .map(|t| t.id.clone())
                                .collect()
                        };
                        ids.extend(to_add);
                    }
                    if ui.link("Clear visible").clicked() {
                        let to_remove: HashSet<&str> =
                            visible.iter().map(|t| t.id.as_str()).collect();
                        ids.retain(|id| !to_remove.contains(id.as_str()));
                    }
                });
                if visible.is_empty() {
                    ui.weak("No matches. Change the search or filters.");
                }
                if !visible.iter().any(|t| t.id == self.focus) {
                    self.focus = visible.first().map(|t| t.id.clone()).unwrap_or_default();
                }
                let row_height = ui.spacing().interact_size.y;
                let mut toggled: Option<(&str, bool)> = None;
                {
                    let selected_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
                    ScrollArea::vertical()
                        .id_salt(("techniques", &self.category, q, self.selected_only))
                        .max_height(if stacked { 125. } else { height })
                        .show_rows(ui, row_height, visible.len(), |ui, range| {
                            for &t in &visible[range] {
                                ui.horizontal(|ui| {
                                    let mut checked = selected_set.contains(t.id.as_str());
                                    if ui.checkbox(&mut checked, "").changed() {
                                        toggled = Some((t.id.as_str(), checked));
                                        self.focus = t.id.clone();
                                    }
                                    if self.pending.contains(&t.id.as_str()) {
                                        ui.colored_label(ui.visuals().warn_fg_color, "!")
                                            .on_hover_text("Configuration required");
                                    }
                                    if ui
                                        .add(
                                            Button::selectable(self.focus == t.id, &t.name)
                                                .truncate(),
                                        )
                                        .on_hover_text(&t.name)
                                        .clicked()
                                    {
                                        self.focus = t.id.clone();
                                    }
                                });
                            }
                        });
                }
                if let Some((id, checked)) = toggled {
                    set(ids, id, checked);
                }
            });
            if !stacked {
                ui.separator();
                detail = Some(ui.allocate_space(egui::vec2(panel_width, height + 35.)).1);
            }
        });
        if stacked {
            ui.separator();
            detail = Some(ui.allocate_space(egui::vec2(width, 310.)).1);
        }
        detail
    }

    pub fn details(
        &self,
        ui: &mut Ui,
        catalog: &[TechniqueSummary],
        source: &DataSourceRecord,
        jobs: Option<&[JobRecord]>,
        ids: &mut Vec<String>,
    ) {
        let Some(t) = catalog.iter().find(|t| t.id == self.focus) else {
            return;
        };
        ui.strong(&t.name);
        ui.weak(format!("{}  ·  v{}", t.category, t.version));
        if self.pending.contains(&t.id.as_str()) {
            ui.colored_label(ui.visuals().warn_fg_color, "Configuration required");
        }
        if !self.reviewing {
            ui.label(&t.description);
        }
        ui.separator();
        let status = jobs.map_or("Unavailable", |jobs| {
            jobs.iter()
                .find(|j| {
                    j.case_id == source.case_id
                        && j.data_source_id == source.id
                        && j.parent_job_id.is_some()
                        && j.technique_id.as_ref() == Some(&t.id)
                        && j.technique_version.as_ref() == Some(&t.version)
                })
                .map_or("Not run", |j| j.status.as_str())
        });
        ui.label(format!("Current version: {status}"));
        if !self.reviewing {
            let mut enabled = ids.contains(&t.id);
            if ui.checkbox(&mut enabled, "Include in analysis").changed() {
                set(ids, &t.id, enabled);
            }
        }
    }
}
