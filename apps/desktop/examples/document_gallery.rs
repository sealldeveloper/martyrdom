//! Offline visual regression fixture. Run with cargo run --example document_gallery.
#[path = "../src/document.rs"]
mod document;
use eframe::egui;
struct Gallery;
impl eframe::App for Gallery {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        egui::CentralPanel::default().show_inside(ui, |ui| {
            ui.columns(2, |cols| {
                for (file, text) in [
                    ("index.html", "<h1>Monthly report</h1><p>Totals &amp; notes</p><ul><li>One</li><li>Two</li></ul>"),
                    ("record.xml", "<record id='42'><name>Example</name><notes>Ready</notes></record>"),
                    ("settings.yaml", "enabled: true\noptions:\n  - alpha\n  - beta"),
                    ("list.json", r#"{"items":[1,2],"title":"Example"}"#),
                ] {
                    cols[0].push_id(file, |ui| {
                        ui.separator(); ui.strong(format!("Preview · {file}"));
                        document::Document::parse(document::format(file, "").unwrap(), text).unwrap().show(ui);
                    });
                }
                for (file,text) in [("index.html","<h1 class='title'>Monthly report</h1>"),("record.xml","<record id='42'>Example</record>"),("script.py","def hello(name):\n    return 'Hello ' + name"),("script.js","const square = n => n ** 2;"),("App.cs","public class Example { int Count = 42; }"),("style.css","body { color: #f0f0f0; margin: 1em; }")] {
                    cols[1].separator(); cols[1].strong(format!("Text · {file}"));
                    document::source(&mut cols[1], file, "", text);
                }
            });
        });
    }
}
fn main() -> eframe::Result {
    eframe::run_native(
        "Document gallery",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1040., 650.]),
            ..Default::default()
        },
        Box::new(|_| Ok(Box::new(Gallery))),
    )
}
