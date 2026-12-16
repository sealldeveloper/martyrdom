//! Case Explorer icons, in a 16-point grid. No platform icon font required.
use crate::theme;
use eframe::egui::{self, Color32, Rect, Stroke, StrokeKind, vec2};

pub fn icon(label: &str, active: bool) -> egui::Atom<'static> {
    let kind = match label.split('·').next().unwrap_or(label).trim() {
        "Windows" | "Windows result types" => "windows",
        "macOS" => "apple",
        "Linux" => "penguin",
        "Network" | "Network activity" | "Networking & devices" => "network",
        "Operating systems" | "Virtualization & memory" | "Memory explorer" => "screen",
        "System & identities" | "OS Accounts" | "All profiles" | "Profile" => "person",
        "Authentication & sessions" | "Encryption indicators" => "lock",
        "Security & privacy" | "Security" | "Malware & rule matches" => "shield",
        "Data sources" | "Source" | "Recovery & caches" => "disk",
        "Cases" => "case",
        "File Views" | "Files & file systems" | "Recent files & bookmarks" => "folder",
        "Applications"
        | "Applications & usage"
        | "Installed software"
        | "Launchers & MIME associations"
        | "Artifact catalog" => "grid",
        "Package history" | "Data Artifacts" => "box",
        "Program execution" => "play",
        "Services & startup" | "Services & persistence" => "sliders",
        "User activity & downloads" => "download",
        "Usage & timeline" | "Timeline & reports" => "clock",
        "System logs" | "Event logs" => "list",
        "File system activity" | "Filesystem activity" => "pulse",
        "Web activity" | "Web Artifacts" | "Browser" => "globe",
        "Cloud services" => "cloud",
        "Trash & thumbnails" => "trash",
        "Developer tools" => "code",
        "Shell history" => "terminal",
        "Finder" => "finder",
        "Email" | "Email & communications" => "mail",
        "Chats & contacts" | "Communications" => "chat",
        "Media & location" | "Steganography" => "image",
        "Geolocation" => "pin",
        "Mobile" => "phone",
        "Reports" | "Generated reports" | "Documents" | "Notes & reminders" => "document",
        "Analysis Results" | "Search & review" | "Keyword hits" => "search",
        "Hash set hits" => "hash",
        "Interesting files" => "flag",
        "Tags" => "tag",
        "Type" => "layers",
        "Accounts & sessions" | "Clients & identities" | "Identity & form data" => "person",
        "Activity" | "Activity & usage" | "File-system activity" => "pulse",
        "Application logs & databases" | "Cache & storage" => "disk",
        "Calls, messages & contacts" | "Messages & attachments" => "chat",
        "Configuration" | "Sessions & policy" => "sliders",
        "Cross-platform" | "File types" => "layers",
        "Data source integrity" | "Security posture" => "shield",
        "Analysis results" | "Detections" => "search",
        "Drone evidence" | "Locations & GPS" => "pin",
        "Files & hashes" => "hash",
        "Images & thumbnails" => "image",
        "Memory analysis" | "Virtual machines" => "screen",
        "Mobile records" => "phone",
        "Platform reports" | "Headers-only metadata" => "document",
        "Server requests" => "network",
        "Slack installations" => "hash",
        "Timeline events" => "clock",
        _ => "group",
    };
    egui::Atom::paint([16., 16.], move |ui, args| {
        let pen = ui.painter();
        let c = if active {
            theme::ACCENT
        } else {
            match kind {
                "windows" => Color32::from_rgb(100, 181, 243),
                "apple" => theme::TEXT,
                "penguin" => Color32::from_rgb(226, 185, 95),
                "network" => Color32::from_rgb(100, 196, 174),
                _ => theme::MUTED,
            }
        };
        let s = Stroke::new(1.3, c);
        let p = |x, y| args.rect.min + vec2(x, y);
        let line = |a: &[(f32, f32)]| {
            pen.add(egui::Shape::line(
                a.iter().map(|&(x, y)| p(x, y)).collect(),
                s,
            ));
        };
        let rect = |x, y, w, h| Rect::from_min_size(p(x, y), vec2(w, h));
        let frame = |x, y, w, h| {
            pen.rect_stroke(rect(x, y, w, h), 1., s, StrokeKind::Inside);
        };
        let ring = |x, y, r| {
            pen.circle_stroke(p(x, y), r, s);
        };
        let dot = |x, y, r| {
            pen.circle_filled(p(x, y), r, c);
        };
        match kind {
            "windows" | "grid" => {
                for x in [1., 9.] {
                    for y in [1., 9.] {
                        if kind == "windows" {
                            pen.rect_filled(rect(x, y, 6., 6.), 0., c);
                        } else {
                            frame(x, y, 6., 6.);
                        }
                    }
                }
            }
            "apple" => {
                line(&[(8., 4.), (10., 1.), (11., 1.), (9., 3.)]);
                line(&[
                    (13., 5.),
                    (11., 4.),
                    (8., 5.),
                    (5., 4.),
                    (3., 5.),
                    (2., 8.),
                    (3., 11.),
                    (5., 14.),
                    (6., 14.),
                    (8., 13.),
                    (10., 14.),
                    (11., 14.),
                    (14., 10.),
                    (12., 9.),
                    (11.5, 7.),
                    (13., 5.),
                ]);
            }
            "penguin" => {
                line(&[
                    (2., 13.),
                    (4., 7.),
                    (5., 3.),
                    (6., 2.),
                    (10., 2.),
                    (11., 3.),
                    (12., 7.),
                    (14., 13.),
                    (9., 14.),
                    (7., 14.),
                    (2., 13.),
                ]);
                dot(6.5, 5., 0.8);
                dot(9.5, 5., 0.8);
                line(&[(6., 7.), (8., 8.), (10., 7.)]);
                line(&[(4., 13.), (6., 10.), (10., 10.), (12., 13.)]);
            }
            "network" => {
                ring(8., 3., 2.);
                ring(3., 13., 2.);
                ring(13., 13., 2.);
                line(&[(8., 5.), (8., 8.)]);
                line(&[(3., 11.), (3., 8.), (13., 8.), (13., 11.)]);
            }
            "screen" => {
                frame(1., 2., 14., 10.);
                line(&[(8., 12.), (8., 14.)]);
                line(&[(4., 14.), (12., 14.)]);
            }
            "person" => {
                ring(8., 5., 3.);
                line(&[
                    (2., 14.),
                    (3., 11.),
                    (6., 10.),
                    (10., 10.),
                    (13., 11.),
                    (14., 14.),
                ]);
            }
            "shield" => line(&[
                (8., 1.),
                (14., 3.),
                (13., 10.),
                (8., 15.),
                (3., 10.),
                (2., 3.),
                (8., 1.),
            ]),
            "lock" => {
                frame(3., 7., 10., 8.);
                line(&[
                    (5., 7.),
                    (5., 4.),
                    (6., 2.),
                    (10., 2.),
                    (11., 4.),
                    (11., 7.),
                ]);
                dot(8., 11., 1.);
            }
            "disk" => {
                frame(1., 8., 14., 6.);
                line(&[(1., 9.), (4., 3.), (12., 3.), (15., 9.)]);
                dot(12., 11., 1.);
            }
            "case" => {
                frame(1., 5., 14., 9.);
                frame(5., 2., 6., 4.);
                line(&[(1., 9.), (15., 9.)]);
            }
            "folder" => line(&[
                (1., 3.),
                (6., 3.),
                (8., 5.),
                (15., 5.),
                (15., 13.),
                (1., 13.),
                (1., 3.),
            ]),
            "box" => {
                line(&[
                    (1., 5.),
                    (8., 1.),
                    (15., 5.),
                    (15., 11.),
                    (8., 15.),
                    (1., 11.),
                    (1., 5.),
                    (8., 9.),
                    (15., 5.),
                ]);
                line(&[(8., 9.), (8., 15.)]);
            }
            "play" => line(&[(4., 2.), (14., 8.), (4., 14.), (4., 2.)]),
            "sliders" => {
                for (x, y) in [(5., 5.), (11., 11.)] {
                    line(&[(1., y), (15., y)]);
                    dot(x, y, 2.);
                }
            }
            "download" => {
                line(&[(8., 1.), (8., 11.)]);
                line(&[(4., 7.), (8., 11.), (12., 7.)]);
                line(&[(2., 12.), (2., 14.), (14., 14.), (14., 12.)]);
            }
            "clock" => {
                ring(8., 8., 6.5);
                line(&[(8., 4.), (8., 8.), (11., 10.)]);
            }
            "list" => {
                for y in [3., 8., 13.] {
                    dot(2., y, 1.);
                    line(&[(5., y), (15., y)]);
                }
            }
            "pulse" => line(&[
                (1., 8.),
                (4., 8.),
                (6., 2.),
                (9., 14.),
                (11., 8.),
                (15., 8.),
            ]),
            "globe" => {
                ring(8., 8., 6.5);
                line(&[(1.5, 8.), (14.5, 8.)]);
                line(&[
                    (8., 1.5),
                    (5., 6.),
                    (5., 10.),
                    (8., 14.5),
                    (11., 10.),
                    (11., 6.),
                    (8., 1.5),
                ]);
            }
            "cloud" => line(&[
                (3., 12.),
                (1., 10.),
                (1., 8.),
                (4., 6.),
                (5., 4.),
                (8., 3.),
                (11., 4.),
                (12., 7.),
                (15., 8.),
                (15., 10.),
                (13., 12.),
                (3., 12.),
            ]),
            "trash" => {
                frame(4., 5., 8., 10.);
                line(&[(2., 4.), (14., 4.)]);
                line(&[(6., 2.), (10., 2.)]);
            }
            "code" => {
                line(&[(5., 4.), (1., 8.), (5., 12.)]);
                line(&[(11., 4.), (15., 8.), (11., 12.)]);
                line(&[(9., 2.), (7., 14.)]);
            }
            "terminal" => {
                frame(1., 2., 14., 12.);
                line(&[(4., 5.), (7., 8.), (4., 11.)]);
                line(&[(8., 11.), (12., 11.)]);
            }
            "finder" => {
                frame(1., 1., 14., 14.);
                line(&[(9., 1.), (7., 8.), (9., 8.), (10., 15.)]);
                dot(5., 5., 0.9);
                dot(12., 5., 0.9);
                line(&[(4., 10.), (8., 12.), (13., 10.)]);
            }
            "mail" => {
                frame(1., 3., 14., 10.);
                line(&[(1., 3.), (8., 9.), (15., 3.)]);
            }
            "chat" => line(&[
                (1., 2.),
                (15., 2.),
                (15., 11.),
                (8., 11.),
                (4., 15.),
                (4., 11.),
                (1., 11.),
                (1., 2.),
            ]),
            "image" => {
                frame(1., 2., 14., 12.);
                dot(5., 6., 1.5);
                line(&[(2., 13.), (6., 9.), (8., 11.), (11., 7.), (15., 11.)]);
            }
            "pin" => {
                ring(8., 6., 4.5);
                dot(8., 6., 1.4);
                line(&[(4., 8.), (8., 15.), (12., 8.)]);
            }
            "phone" => {
                frame(4., 1., 8., 14.);
                dot(8., 12., 1.);
            }
            "document" => {
                frame(3., 1., 10., 14.);
                for y in [5., 8., 11.] {
                    line(&[(5., y), (11., y)]);
                }
            }
            "search" => {
                ring(6.5, 6.5, 5.);
                line(&[(10., 10.), (15., 15.)]);
            }
            "hash" => {
                for v in [5., 11.] {
                    line(&[(v + 1., 1.), (v - 1., 15.)]);
                    line(&[(1., v), (15., v)]);
                }
            }
            "flag" => line(&[
                (3., 15.),
                (3., 2.),
                (13., 2.),
                (11., 5.),
                (13., 8.),
                (3., 8.),
            ]),
            "tag" => {
                line(&[(1., 2.), (8., 2.), (15., 9.), (9., 15.), (1., 7.), (1., 2.)]);
                dot(5., 5., 1.);
            }
            "layers" => {
                line(&[(1., 5.), (8., 1.), (15., 5.), (8., 9.), (1., 5.)]);
                for y in [8., 11.] {
                    line(&[(1., y), (8., y + 4.), (15., y)]);
                }
            }
            _ => {
                frame(1., 1., 6., 6.);
                frame(9., 1., 6., 6.);
                frame(5., 9., 6., 6.);
            }
        }
    })
}
