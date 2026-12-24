use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or(manifest_dir);

    if let Err(diagnostics) = oaktree_hygiene::enforce_compile_time_hygiene(&workspace_root) {
        panic!("Oaktree compile-time hygiene gate failed:\n{diagnostics}");
    }
}
