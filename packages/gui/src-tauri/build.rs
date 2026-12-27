use std::path::PathBuf;
use std::process::Command;

fn main() {
    // Capture monorepo root at build time so AppImage / installed binaries can still
    // locate packages/core/dist/rpc/stdio-server.js when launched from /tmp/.mount_* or $HOME.
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        let p = PathBuf::from(&manifest_dir);
        // Ensure Tauri's bundled resource directory exists during `cargo check` / `tauri dev`
        let _ = std::fs::create_dir_all(p.join("sidecar-stage"));
        if let Some(workspace_root) = p.parent().and_then(|d| d.parent()).and_then(|d| d.parent()) {
            println!(
                "cargo:rustc-env=SW_AUDITOR_BUILD_WORKSPACE={}",
                workspace_root.display()
            );
        }
    }

    // Capture the node binary used during build (helpful when GUI launchers omit ~/.local/bin or nvm from PATH)
    let which_cmd = if cfg!(windows) { "where" } else { "which" };
    if let Ok(output) = Command::new(which_cmd).arg("node").output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(first_line) = stdout.lines().next() {
                let trimmed = first_line.trim();
                if !trimmed.is_empty() {
                    println!("cargo:rustc-env=SW_AUDITOR_BUILD_NODE_BIN={trimmed}");
                }
            }
        }
    }

    tauri_build::build();
}
