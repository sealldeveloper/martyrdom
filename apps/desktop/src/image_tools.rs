//! Advisory only: never execute a program or touch evidence to populate the picker.
use std::{env, path::Path};

pub fn availability() -> String {
    let mut missing = vec![];
    for (variable, tool) in [
        ("MARTYRDOM_TSK_LOADDB", "tsk_loaddb"),
        ("MARTYRDOM_TSK_ICAT", "icat"),
        ("MARTYRDOM_TSK_FLS", "fls"),
    ] {
        let configured = martyrdom_api::image::resolve_tsk_program(variable, tool);
        let path = Path::new(&configured);
        let found = if path.components().count() > 1 {
            path.is_file()
        } else {
            env::var_os("PATH").is_some_and(|paths| {
                env::split_paths(&paths).any(|dir| {
                    let file = dir.join(path);
                    file.is_file() || (cfg!(windows) && file.with_extension("exe").is_file())
                })
            })
        };
        if !found {
            missing.push(tool);
        }
    }
    if missing.is_empty() {
        "TSK program files found. Format compatibility is checked on admission.".into()
    } else {
        format!(
            "TSK tools not found: {}. Logical AD1/ZIP images still work; raw/E01 disk images need The Sleuth Kit.",
            missing.join(", ")
        )
    }
}
