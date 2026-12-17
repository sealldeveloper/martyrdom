use std::{env, path::PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let exports_dir = manifest_dir.join("exports");

    let map_path = exports_dir.join("martyrdom.map");
    let macos_path = exports_dir.join("martyrdom.macos.exp");
    let def_path = exports_dir.join("martyrdom.def");

    println!("cargo:rerun-if-changed={}", map_path.display());
    println!("cargo:rerun-if-changed={}", macos_path.display());
    println!("cargo:rerun-if-changed={}", def_path.display());

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    match target_os.as_str() {
        "linux" | "freebsd" | "netbsd" | "openbsd" => {
            // rustc already supplies an anonymous --version-script for cdylib
            // that exports only this crate's #[no_mangle] extern "C" symbols.
            // --exclude-libs,ALL ensures static C/C++ archives (DuckDB, SQLite)
            // never leak into the dynamic symbol table.
            println!("cargo:rustc-cdylib-link-arg=-Wl,--exclude-libs,ALL");
            println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libmartyrdom.so.1");
        }
        "macos" => {
            println!(
                "cargo:rustc-cdylib-link-arg=-Wl,-exported_symbols_list,{}",
                macos_path.display()
            );
            println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libmartyrdom.1.dylib");
        }
        "windows" => {
            if target_env == "msvc" {
                println!("cargo:rustc-cdylib-link-arg=/DEF:{}", def_path.display());
            } else {
                println!("cargo:rustc-cdylib-link-arg={}", def_path.display());
            }
        }
        _ => {}
    }
}
