fn maybe_init_imports_on_ci() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        return;
    }
  let imports = std::path::Path::new("IMPORTS");
    let empty = imports
        .read_dir()
        .ok()
        .is_none_or(|mut d| d.next().is_none());
    if !empty {
        return;
    }
    eprintln!("cargo:warning=IMPORTS empty on CI — initializing KAT-Recordings submodule");
    let status = std::process::Command::new("git")
        .args(["submodule", "update", "--init", "--depth", "1", "IMPORTS"])
        .status()
        .expect("run git submodule update");
    if !status.success() {
        panic!("git submodule update --init IMPORTS failed (exit {status})");
    }
}

fn main() {
    maybe_init_imports_on_ci();
    // Use pkg-config to find libhackrf and emit the correct linker search paths.
    // This is needed because the libhackrf Rust crate uses #[link(name = "hackrf")]
    // but doesn't ship a build script to locate the system library.
    match pkg_config::Config::new()
        .atleast_version("0.5")
        .probe("libhackrf")
    {
        Ok(lib) => {
            for path in &lib.link_paths {
                println!("cargo:rustc-link-search=native={}", path.display());
            }
        }
        Err(_) => {
            // Fallback: try common Homebrew / system paths
            println!("cargo:rustc-link-search=native=/usr/local/lib");
            println!("cargo:rustc-link-search=native=/opt/homebrew/lib");
            println!("cargo:rustc-link-search=native=/usr/lib");
        }
    }
}
