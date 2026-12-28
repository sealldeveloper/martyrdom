//! Session-only navigation. Resolve addresses through the same validated branch
//! cache as the tree. A walk never selects intermediate keys or loads their values.
use super::*;
use martyrdom_registry_view::MAX_PATH_BYTES;

const MAX_TABS: usize = 16;
const MAX_HISTORY: usize = 64;
const MAX_FAVORITES: usize = 128;

#[derive(Debug, Default)]
pub(super) struct Navigation {
    address: String,
    tabs: Vec<Tab>,
    active: usize,
    favorites: Vec<Favorite>,
    pending: Option<Walk>,
    error: Option<String>,
}

#[derive(Debug)]
struct Favorite {
    hive: HiveLocator,
    path: String,
    note: String,
}

#[derive(Debug, Default)]
struct Tab {
    history: Vec<String>,
    position: usize,
}

impl Tab {
    fn record(&mut self, path: &str) {
        if self.history.get(self.position).is_some_and(|p| p == path) {
            return;
        }
        self.history.truncate(self.position + 1);
        if self.history.len() == MAX_HISTORY {
            self.history.remove(0);
        }
        self.position = self.history.len();
        self.history.push(path.to_owned());
    }
}

#[derive(Debug)]
enum Destination {
    Visit(String),
    History(usize),
    Tab { index: usize, close_current: bool },
}

#[derive(Debug)]
struct Walk {
    destination: Destination,
    target: String,
    waiting: Option<Request>,
    cursors: HashSet<(usize, String)>,
    steps: usize,
}

fn address(root: &str, input: &str) -> Result<String, &'static str> {
    if input.trim().is_empty()
        || input.len() > MAX_PATH_BYTES
        || input.chars().any(char::is_control)
    {
        return Err("Enter a valid registry key path.");
    }
    let path = input.trim_matches(['/', '\\']).replace('/', "\\");
    let first = path.split('\\').next().unwrap_or_default();
    let target = if path.is_empty() {
        root.to_owned()
    } else if first.eq_ignore_ascii_case(root) {
        path
    } else {
        format!("{root}\\{path}")
    };
    if target.len() > MAX_PATH_BYTES
        || target.split('\\').any(str::is_empty)
        || target.matches('\\').count() > MAX_TREE_DEPTH
    {
        return Err("Key path exceeds the tree limit or contains an empty component.");
    }
    Ok(target)
}

impl RegistryView {
    /// Call when opening a hive or clearing the branch cache. Favorites are
    /// scoped by exact locator and live only until RegistryView::clear.
    pub(super) fn navigation_reset(&mut self) {
        self.nav.pending = None;
        self.nav.error = None;
        if self.selected_key.is_none() {
            self.nav.tabs.clear();
            self.nav.active = 0;
            self.nav.address.clear();
        } else {
            self.navigation_selected();
        }
    }

    /// Tree/search selections supersede any outstanding address walk.
    pub(super) fn navigation_selected(&mut self) {
        let Some(key) = &self.selected_key else {
            return;
        };
        let nav = &mut self.nav;
        nav.pending = None;
        nav.error = None;
        nav.address.clone_from(&key.path);
        if nav.tabs.is_empty() {
            nav.tabs.push(Tab::default());
        }
        nav.tabs[nav.active].record(&key.path);
    }

    fn navigate(&mut self, destination: Destination) -> Option<Request> {
        self.nav.pending = None;
        self.nav.error = None;
        let root = &self.opened.as_ref()?.root.path;
        let input = match &destination {
            Destination::Visit(path) => path,
            Destination::History(i) => self.nav.tabs.get(self.nav.active)?.history.get(*i)?,
            Destination::Tab { index, .. } => {
                let tab = self.nav.tabs.get(*index)?;
                tab.history.get(tab.position)?
            }
        };
        self.nav.address.clone_from(input);
        let target = match address(root, input) {
            Ok(path) => path,
            Err(message) => {
                self.nav.error = Some(message.into());
                return None;
            }
        };
        self.advance(Walk {
            destination,
            target,
            waiting: None,
            cursors: HashSet::new(),
            steps: 0,
        })
    }

    /// Called only after apply_reply accepted a Keys reply (including errors).
    pub(super) fn navigation_reply(&mut self, request: &Request) -> Option<Request> {
        if self.nav.pending.as_ref()?.waiting.as_ref() != Some(request) {
            return None;
        }
        let walk = self.nav.pending.take()?;
        let Operation::Keys(query) = &request.operation else {
            return None;
        };
        if self.selected_hive() != Some(&query.locator) {
            return None;
        }
        let branch = self.branches.get(&query.parent_path)?;
        if let Some(message) = &branch.page.error {
            self.nav.error = Some(format!("Could not load {}: {message}", query.parent_path));
            return None;
        }
        self.advance(walk)
    }

    // Restart at the root on each reply so a replaced ancestor cannot leave
    // us following a detached subtree. At most one worker request per step.
    fn advance(&mut self, mut walk: Walk) -> Option<Request> {
        let mut key = self.opened.as_ref()?.root.clone();
        for component in walk.target.split('\\').skip(1) {
            let parent = &key.path;
            let branch = self.branches.entry(parent.clone()).or_default();
            branch.expanded = true;
            let page = branch.page.page.as_ref();
            if let Some(child) = page.and_then(|p| {
                p.items.iter().find(|k| {
                    k.path
                        .rsplit('\\')
                        .next()
                        .is_some_and(|name| name.eq_ignore_ascii_case(component))
                })
            }) {
                key = child.clone();
                continue;
            }
            walk.steps += 1;
            if walk.steps > MAX_TREE_ROWS {
                self.nav.error = Some("Key page limit reached.".into());
                return None;
            }
            if let Some(request) = &branch.page.pending {
                walk.waiting = Some(request.clone());
                self.nav.pending = Some(walk);
                return None;
            }
            let cursor = if let Some(page) = page.filter(|_| branch.page.error.is_none()) {
                let Some(next) = &page.next_cursor else {
                    self.nav.error = Some(if page.truncated {
                        format!("Cannot resolve {component}: child list is truncated.")
                    } else {
                        format!("Key not found: {}", walk.target)
                    });
                    return None;
                };
                let next = next.expose().to_owned();
                if next.trim().is_empty() || !walk.cursors.insert((parent.len(), next.clone())) {
                    self.nav.error = Some("Key paging did not advance.".into());
                    return None;
                }
                Some(next)
            } else {
                None
            };
            if self.total_tree_items() >= MAX_TREE_ROWS {
                self.nav.error = Some("Tree limit reached. Refresh the hive and try again.".into());
                return None;
            }
            let append = cursor.is_some();
            let request = self.load_keys(parent, cursor, append)?;
            walk.waiting = Some(request.clone());
            self.nav.pending = Some(walk);
            return Some(request);
        }
        if self.selected_hive() != Some(&key.provenance.evidence.locator) {
            return None;
        }
        // Commit history/tab changes only after successful resolution.
        let nav = &mut self.nav;
        match walk.destination {
            Destination::Visit(_) => {}
            Destination::History(i) => nav.tabs[nav.active].position = i,
            Destination::Tab {
                index,
                close_current,
            } => {
                let old = nav.active;
                nav.active = index;
                if close_current && old != index {
                    nav.tabs.remove(old);
                    if old < index {
                        nav.active -= 1;
                    }
                }
            }
        }
        let request = self.select_key_summary(key);
        if request.is_none() {
            self.navigation_selected();
        }
        request
    }

    pub(super) fn navigation_ui(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let (Some(key), Some(hive), Some(opened)) =
            (&self.selected_key, &self.selected_locator, &self.opened)
        else {
            return;
        };
        if self.nav.tabs.is_empty() {
            return;
        }
        let nav = &mut self.nav;
        if let Some(waiting) = nav.pending.as_ref().and_then(|w| w.waiting.as_ref())
            && let Operation::Keys(query) = &waiting.operation
            && self
                .branches
                .get(&query.parent_path)
                .and_then(|b| b.page.pending.as_ref())
                != Some(waiting)
        {
            nav.pending = None;
            nav.error = Some("Key request was replaced. Try again.".into());
        }
        let mut go = None;
        ui.horizontal_wrapped(|ui| {
            let tab = &nav.tabs[nav.active];
            if ui
                .add_enabled(tab.position > 0, egui::Button::new("←"))
                .on_hover_text("Back")
                .clicked()
            {
                go = Some(Destination::History(tab.position - 1));
            }
            if ui
                .add_enabled(
                    tab.position + 1 < tab.history.len(),
                    egui::Button::new("→"),
                )
                .on_hover_text("Forward")
                .clicked()
            {
                go = Some(Destination::History(tab.position + 1));
            }
            if ui
                .add_enabled(key.path != opened.root.path, egui::Button::new("↑"))
                .on_hover_text("Parent key")
                .clicked()
                && let Some((parent, _)) = key.path.rsplit_once('\\')
            {
                go = Some(Destination::Visit(parent.into()));
            }
            let width = (ui.available_width() - 185.0).max(110.0);
            let edit = ui.add(
                egui::TextEdit::singleline(&mut nav.address)
                    .desired_width(width)
                    .hint_text("Key path"),
            );
            if edit.changed() {
                nav.pending = None;
                nav.error = None;
            }
            if ui.button("Go").clicked()
                || (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                go = Some(Destination::Visit(nav.address.clone()));
            }
            if ui
                .add_enabled(nav.tabs.len() < MAX_TABS, egui::Button::new("+"))
                .on_hover_text("Open current key in a new tab")
                .clicked()
            {
                nav.pending = None;
                nav.error = None;
                nav.active = nav.tabs.len();
                let mut tab = Tab::default();
                tab.record(&key.path);
                nav.tabs.push(tab);
                nav.address.clone_from(&key.path);
            }
            ui.menu_button("★", |ui| {
                ui.label("Favorites (session · current hive)");
                let saved = nav
                    .favorites
                    .iter()
                    .any(|f| &f.hive == hive && f.path == key.path);
                if ui
                    .add_enabled(
                        !saved && nav.favorites.len() < MAX_FAVORITES,
                        egui::Button::new("Add current key"),
                    )
                    .clicked()
                {
                    nav.favorites.push(Favorite {
                        hive: hive.clone(),
                        path: key.path.clone(),
                        note: String::new(),
                    });
                }
                let mut remove = None;
                egui::ScrollArea::vertical()
                    .max_height(280.0)
                    .show(ui, |ui| {
                        for (i, f) in nav
                            .favorites
                            .iter_mut()
                            .enumerate()
                            .filter(|(_, f)| &f.hive == hive)
                        {
                            ui.push_id(&f.path, |ui| {
                                ui.separator();
                                if ui.button(f.path.as_str()).clicked() {
                                    go = Some(Destination::Visit(f.path.clone()));
                                    ui.close();
                                }
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut f.note)
                                            .hint_text("Note")
                                            .char_limit(512),
                                    );
                                    if ui.small_button("Remove").clicked() {
                                        remove = Some(i);
                                    }
                                });
                            });
                        }
                    });
                if let Some(i) = remove {
                    nav.favorites.remove(i);
                }
            });
        });
        if nav.tabs.len() > 1 || nav.pending.is_some() {
            ui.horizontal_wrapped(|ui| {
                if nav.tabs.len() > 1 {
                    for (index, tab) in nav.tabs.iter().enumerate() {
                        let path = &tab.history[tab.position];
                        let name = path.rsplit('\\').next().unwrap_or(path);
                        if ui
                            .add(egui::Button::selectable(index == nav.active, name).truncate())
                            .on_hover_text(path)
                            .clicked()
                        {
                            go = Some(Destination::Tab {
                                index,
                                close_current: false,
                            });
                        }
                    }
                    if ui.small_button("Close tab").clicked() {
                        let index = if nav.active == 0 { 1 } else { nav.active - 1 };
                        go = Some(Destination::Tab {
                            index,
                            close_current: true,
                        });
                    }
                }
                if nav.pending.is_some() {
                    ui.spinner();
                    if ui.small_button("Cancel").clicked() {
                        nav.pending = None;
                        nav.address.clone_from(&key.path);
                    }
                }
            });
        }
        if let Some(message) = &nav.error {
            ui.colored_label(ERROR, message);
        }
        if let Some(destination) = go
            && let Some(request) = self.navigate(destination)
        {
            actions.push(Action::Request(request));
        }
    }
}

#[cfg(test)]
mod navigation_tests {
    use super::super::tests::{key, locator, page, select_and_open};
    use super::*;

    fn view() -> RegistryView {
        let mut view = RegistryView::new();
        select_and_open(&mut view, "case", "source", HiveKind::Software);
        view
    }

    fn child(path: &str) -> RegistryKeySummary {
        let mut item = key(locator("case", "source", "file"), HiveKind::Software);
        item.name = path.rsplit('\\').next().unwrap().into();
        item.path = path.into();
        item.provenance.key_path = path.into();
        item
    }

    #[test]
    fn walk_pages_and_loads_only_final_values() {
        let mut v = view();
        let first = v.navigate(Destination::Visit("a/b".into())).unwrap();
        let mut children = page(vec![child(r"ROOT\Other")]);
        children.next_cursor = Some(cursor_from_string("opaque".into()));
        let more = v.apply_reply(&first, Ok(Reply::Keys(children))).remove(0);
        assert!(matches!(&more.operation, Operation::Keys(q)
            if q.page.cursor.as_ref().unwrap().expose() == "opaque"));
        let next = v
            .apply_reply(&more, Ok(Reply::Keys(page(vec![child(r"ROOT\A")]))))
            .remove(0);
        assert_eq!(v.selected_key().unwrap().path, "ROOT");
        let values = v.apply_reply(&next, Ok(Reply::Keys(page(vec![child(r"ROOT\A\B")]))));
        assert!(matches!(&values[0].operation, Operation::Values(q) if q.key_path == r"ROOT\A\B"));
        assert_eq!(v.nav.tabs[0].history, ["ROOT", r"ROOT\A\B"]);
        v.navigate(Destination::History(0)).unwrap();
        assert_eq!(v.nav.address, "ROOT");
        v.navigate(Destination::History(1)).unwrap();
        assert_eq!(v.nav.address, r"ROOT\A\B");
    }

    #[test]
    fn superseded_walk_cannot_select_or_continue() {
        let mut v = view();
        let first = v.navigate(Destination::Visit("A/B".into())).unwrap();
        assert!(v.navigate(Destination::Visit("ROOT".into())).is_none());
        assert!(
            v.apply_reply(&first, Ok(Reply::Keys(page(vec![child(r"ROOT\A")]))))
                .is_empty()
        );
        assert_eq!(v.nav.address, "ROOT");
        assert!(v.nav.pending.is_none());
    }

    #[test]
    fn failed_tab_switch_keeps_current_tab_and_history() {
        let mut v = view();
        let mut tab = Tab::default();
        tab.record(r"ROOT\A");
        v.nav.tabs.push(tab);
        let request = v
            .navigate(Destination::Tab {
                index: 1,
                close_current: true,
            })
            .unwrap();
        assert!(
            v.apply_reply(&request, Err("unavailable".into()))
                .is_empty()
        );
        assert!(v.nav.error.as_ref().unwrap().contains("unavailable"));
        assert_eq!(v.nav.tabs.len(), 2);
        assert_eq!(v.nav.active, 0);
        assert_eq!(v.nav.tabs[0].history, ["ROOT"]);
        assert!(v.nav.pending.is_none());
    }

    #[test]
    fn invalid_addresses_do_not_start_requests() {
        let mut v = view();
        for path in ["", "A//B", "A\nB", &"x".repeat(MAX_PATH_BYTES)] {
            assert!(v.navigate(Destination::Visit(path.into())).is_none());
            assert!(v.nav.error.is_some());
            assert!(v.branches.is_empty());
        }
    }
}
