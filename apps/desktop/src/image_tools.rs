//! Advisory only: never execute a program or touch evidence to populate the picker.
use std::{env, path::Path};

pub fn availability() -> String {
    let mut missing = vec![];
    for (variable, tool) in [
        ("POSTMORTEM_TSK_LOADDB", "tsk_loaddb"),
        ("POSTMORTEM_TSK_ICAT", "icat"),
        ("POSTMORTEM_TSK_FLS", "fls"),
    ] {
        let configured = env::var_os(variable).unwrap_or_else(|| tool.into());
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
            "TSK tools not found: {}. Image indexing or content reads may fail.",
            missing.join(", ")
        )
    }
}
