use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    link_libfido2();
    generate_catalogs();
}

fn link_libfido2() {
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_LIBDIR");
    if let Ok(output) = Command::new("pkg-config").args(["--libs-only-L", "libfido2"]).output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for flag in stdout.split_whitespace() {
                if let Some(path) = flag.strip_prefix("-L") {
                    if !path.is_empty() {
                        println!("cargo:rustc-link-search=native={path}");
                    }
                }
            }
        }
    }
    println!("cargo:rustc-link-lib=fido2");
}

fn generate_catalogs() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let directory = root.join("../i18n");
    println!("cargo:rerun-if-changed={}", directory.display());
    let mut codes: Vec<_> = fs::read_dir(directory)
        .expect("read localization catalogs")
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|value| value == "json"))
        .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    codes.sort();
    let mut source = String::from("const CATALOGS: &[(&str, &str)] = &[\n");
    for code in codes {
        source.push_str(&format!(
            "({code:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../i18n/{code}.json\"))),\n"
        ));
    }
    source.push_str("];\n");
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("catalogs.rs"), source).unwrap();
}
