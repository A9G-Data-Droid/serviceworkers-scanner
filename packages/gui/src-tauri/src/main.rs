#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{Manager, State};

struct SidecarProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_lines: Arc<Mutex<Vec<String>>>,
}

impl Drop for SidecarProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct SidecarInner {
    process: Mutex<Option<SidecarProcess>>,
    last_stderr: Mutex<Vec<String>>,
    next_id: AtomicU64,
}

struct SidecarState {
    shared: Arc<SidecarInner>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SidecarDiagnostics {
    node_bin: Option<String>,
    node_version: Option<String>,
    node_error: Option<String>,
    node_searched: Vec<String>,
    sidecar_path: Option<String>,
    sidecar_error: Option<String>,
    sidecar_searched: Vec<String>,
    sidecar_running: bool,
    recent_stderr: Vec<String>,
    hints: Vec<String>,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn find_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn probe_node_version(node_path: &Path) -> Result<String, String> {
    let out = Command::new(node_path)
        .arg("-v")
        .output()
        .map_err(|e| format!("Failed running {} -v: {e}", node_path.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "{} -v exited with {}: {}",
            node_path.display(),
            out.status,
            err
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn parse_semver(version: &str) -> Option<(u32, u32, u32)> {
    let cleaned = version.trim().trim_start_matches('v');
    let mut parts = cleaned.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    Some((major, minor, patch))
}

fn collect_versioned_node_bins(base_dir: &Path, exe_name: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return Vec::new();
    };
    let mut found: Vec<((u32, u32, u32), PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let dir_name = entry.file_name();
        let ver = parse_semver(&dir_name.to_string_lossy()).unwrap_or((0, 0, 0));
        let bin_candidate = entry.path().join("bin").join(exe_name);
        if bin_candidate.is_file() {
            found.push((ver, bin_candidate));
            continue;
        }
        let direct_candidate = entry.path().join(exe_name);
        if direct_candidate.is_file() {
            found.push((ver, direct_candidate));
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, p)| p).collect()
}

fn resolve_node_binary() -> (Result<(PathBuf, String), String>, Vec<String>) {
    let mut searched = Vec::new();
    let mut candidates: Vec<PathBuf> = Vec::new();
    let exe_name = if cfg!(windows) { "node.exe" } else { "node" };

    // 1. Explicit user override always wins if valid (>= 22)
    if let Ok(custom) = std::env::var("SW_AUDITOR_NODE_BIN") {
        let p = PathBuf::from(custom);
        searched.push(format!("SW_AUDITOR_NODE_BIN={}", p.display()));
        if p.is_file() {
            if let Ok(ver) = probe_node_version(&p) {
                if parse_semver(&ver).map(|(m, _, _)| m).unwrap_or(0) >= 22 {
                    return (Ok((p, ver)), searched);
                }
            }
        }
        candidates.push(p);
    }

    if let Some(build_node) = option_env!("SW_AUDITOR_BUILD_NODE_BIN") {
        let p = PathBuf::from(build_node);
        searched.push(format!("build-time node: {}", p.display()));
        candidates.push(p);
    }

    if let Some(in_path) = find_in_path(exe_name) {
        searched.push(format!("PATH: {}", in_path.display()));
        candidates.push(in_path);
    } else {
        searched.push(format!("PATH ({exe_name} not found)"));
    }

    if let Some(home) = home_dir() {
        // Scan version-manager install directories directly (sorted newest semver first)
        // so desktop launchers / AppImages find pinned Node 26+ even outside the repo cwd.
        let mise_data = std::env::var_os("MISE_DATA_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("XDG_DATA_HOME").map(|d| PathBuf::from(d).join("mise"))
            })
            .unwrap_or_else(|| home.join(".local/share/mise"));
        let asdf_data = std::env::var_os("ASDF_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".asdf"));
        let nvm_dir = std::env::var_os("NVM_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".nvm"));

        for version_root in [
            mise_data.join("installs/node"),
            asdf_data.join("installs/nodejs"),
            nvm_dir.join("versions/node"),
        ] {
            for p in collect_versioned_node_bins(&version_root, exe_name) {
                searched.push(p.display().to_string());
                candidates.push(p);
            }
        }

        let user_paths = [
            mise_data.join("shims").join(exe_name),
            asdf_data.join("shims").join(exe_name),
            home.join(".volta/bin").join(exe_name),
            home.join(".fnm/current/bin").join(exe_name),
            home.join(".local/bin").join(exe_name),
        ];
        for p in user_paths {
            searched.push(p.display().to_string());
            candidates.push(p);
        }
    }

    if !cfg!(windows) {
        for sys in ["/usr/local/bin/node", "/usr/bin/node"] {
            let p = PathBuf::from(sys);
            searched.push(sys.to_string());
            candidates.push(p);
        }
    }

    let mut seen = std::collections::HashSet::new();
    let mut best_compat: Option<((u32, u32, u32), PathBuf, String)> = None;
    let mut fallback_old: Option<(PathBuf, String)> = None;
    let mut last_probe_err: Option<String> = None;

    for candidate in candidates {
        if !seen.insert(candidate.clone()) || !candidate.is_file() {
            continue;
        }
        match probe_node_version(&candidate) {
            Ok(ver) => {
                let semver = parse_semver(&ver).unwrap_or((0, 0, 0));
                // Strongly prefer target Node >= 26.x (pinned in .tool-versions / mise.toml)
                if semver.0 >= 26 {
                    return (Ok((candidate, ver)), searched);
                }
                // Keep highest compatible Node 22..25 (has built-in node:sqlite) as fallback
                if semver.0 >= 22 {
                    let is_newer = best_compat
                        .as_ref()
                        .map(|(best_v, _, _)| semver > *best_v)
                        .unwrap_or(true);
                    if is_newer {
                        best_compat = Some((semver, candidate, ver));
                    }
                } else if fallback_old.is_none() {
                    fallback_old = Some((candidate, ver));
                }
            }
            Err(e) => {
                last_probe_err = Some(e);
            }
        }
    }

    if let Some((_, compat_bin, compat_ver)) = best_compat {
        return (Ok((compat_bin, compat_ver)), searched);
    }

    if let Some((old_bin, old_ver)) = fallback_old {
        return (
            Err(format!(
                "Found Node.js {old_ver} at {}, but Node.js v26.14.0+ (pinned in .tool-versions / mise.toml) is required. Install via `mise install` or `asdf install`, or set SW_AUDITOR_NODE_BIN.",
                old_bin.display()
            )),
            searched,
        );
    }

    let extra = last_probe_err
        .map(|e| format!(" Last probe error: {e}"))
        .unwrap_or_default();
    (
        Err(format!(
            "Could not find a working Node.js (v26.14.0+) executable. Install via `mise install` or `asdf install`, or set SW_AUDITOR_NODE_BIN=/path/to/node.{extra}"
        )),
        searched,
    )
}

fn resolve_sidecar_script(resource_dir: Option<&Path>) -> (Result<PathBuf, String>, Vec<String>) {
    let mut searched = Vec::new();
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(custom) = std::env::var("SW_AUDITOR_SIDECAR_PATH") {
        let p = PathBuf::from(custom);
        searched.push(format!("SW_AUDITOR_SIDECAR_PATH={}", p.display()));
        candidates.push(p);
    }

    // 1. Tauri bundled resource directory (only when packaged with sidecar/node_modules)
    if let Some(res) = resource_dir {
        let bundled_nm = res.join("sidecar/node_modules");
        for rel in ["sidecar/dist/rpc/stdio-server.js", "sidecar/stdio-server.js"] {
            let p = res.join(rel);
            if bundled_nm.is_dir() {
                searched.push(format!("resource_dir: {}", p.display()));
                candidates.push(p);
            } else {
                searched.push(format!(
                    "resource_dir (skipped, missing sidecar/node_modules): {}",
                    p.display()
                ));
            }
        }
    }

    // 2. Current working directory / relative workspace paths
    for rel in [
        "packages/core/dist/rpc/stdio-server.js",
        "../core/dist/rpc/stdio-server.js",
        "../../core/dist/rpc/stdio-server.js",
    ] {
        let p = PathBuf::from(rel);
        searched.push(format!("cwd-relative: {}", p.display()));
        candidates.push(p);
    }

    // 3. Walk up from executable directory (works for direct binary execution in target/release)
    if let Ok(exe_path) = std::env::current_exe() {
        for ancestor in exe_path.ancestors().skip(1).take(6) {
            candidates.push(ancestor.join("packages/core/dist/rpc/stdio-server.js"));
            candidates.push(ancestor.join("core/dist/rpc/stdio-server.js"));
        }
        searched.push(format!("ancestors of {}", exe_path.display()));
    }

    // 4. Build-time monorepo root (critical for AppImage, which mounts inside /tmp/.mount_*)
    if let Some(build_ws) = option_env!("SW_AUDITOR_BUILD_WORKSPACE") {
        let p = PathBuf::from(build_ws).join("packages/core/dist/rpc/stdio-server.js");
        searched.push(format!("build-workspace: {}", p.display()));
        candidates.push(p);
    }

    for candidate in candidates {
        if candidate.is_file() {
            return (Ok(candidate), searched);
        }
    }

    (
        Err(
            "Unable to locate Node.js stdio sidecar (packages/core/dist/rpc/stdio-server.js). Run `npm run build` in the repository or launch with SW_AUDITOR_SIDECAR_PATH=/path/to/stdio-server.js."
                .to_string(),
        ),
        searched,
    )
}

fn spawn_sidecar(resource_dir: Option<&Path>) -> Result<SidecarProcess, String> {
    let (node_res, _) = resolve_node_binary();
    let (node_bin, _node_ver) = node_res?;

    let (script_res, _) = resolve_sidecar_script(resource_dir);
    let script = script_res?;

    let mut cmd = Command::new(&node_bin);
    cmd.arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(res) = resource_dir {
        let bundled_wasm = res.join("sidecar/wasm/sw_scanner_wasm.wasm");
        if bundled_wasm.is_file() {
            cmd.env("SW_AUDITOR_WASM_PATH", bundled_wasm);
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| {
            format!(
                "Failed to spawn Node.js sidecar ({} {}): {e}",
                node_bin.display(),
                script.display()
            )
        })?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to open sidecar stdin pipe".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to open sidecar stdout pipe".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Failed to open sidecar stderr pipe".to_string())?;

    let stderr_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let stderr_sink = Arc::clone(&stderr_lines);
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(mut buf) = stderr_sink.lock() {
                buf.push(line);
                if buf.len() > 40 {
                    buf.remove(0);
                }
            }
        }
    });

    Ok(SidecarProcess {
        child,
        stdin,
        stdout: BufReader::new(stdout),
        stderr_lines,
    })
}

fn collect_recent_stderr(inner: &SidecarInner) -> Vec<String> {
    if let Ok(guard) = inner.process.lock() {
        if let Some(proc) = guard.as_ref() {
            if let Ok(lines) = proc.stderr_lines.lock() {
                if !lines.is_empty() {
                    return lines.clone();
                }
            }
        }
    }
    inner
        .last_stderr
        .lock()
        .map(|v| v.clone())
        .unwrap_or_default()
}

fn build_hints(
    node_err: Option<&str>,
    sidecar_err: Option<&str>,
    stderr: &[String],
) -> Vec<String> {
    let mut hints = Vec::new();
    if node_err.is_some() {
        hints.push(
            "Install Node.js v26.14.0+ or launch the AppImage with SW_AUDITOR_NODE_BIN=\"$(which node)\" ./Service\\ Worker\\ Security\\ Auditor_*.AppImage".to_string(),
        );
    }
    if sidecar_err.is_some() {
        hints.push(
            "Run `npm run build` in the serviceworkers-scanner repo, or launch with SW_AUDITOR_SIDECAR_PATH=/path/to/serviceworkers-scanner/packages/core/dist/rpc/stdio-server.js".to_string(),
        );
    }
    let joined_err = stderr.join("\n");
    if joined_err.contains("libatomic") {
        hints.push("Install libatomic1 (`sudo apt-get install -y libatomic1`) required by Node.js.".to_string());
    }
    if joined_err.contains("node:sqlite") || joined_err.contains("ERR_UNKNOWN_BUILTIN_MODULE") {
        hints.push("The detected Node.js binary is too old for built-in `node:sqlite`. Point SW_AUDITOR_NODE_BIN to Node.js v26.14.0+.".to_string());
    }
    if joined_err.contains("ERR_MODULE_NOT_FOUND") || joined_err.contains("Cannot find package") {
        hints.push("The sidecar runtime dependencies (`node_modules`) are missing from the bundle. Rebuild the desktop app with `npm run gui:build` (which runs `scripts/stage-sidecar.ts`), or run `npm install` in the repository.".to_string());
    }
    if joined_err.contains("NODE_MODULE_VERSION") || joined_err.contains("ERR_DLOPEN_FAILED") {
        hints.push("Native addon ABI mismatch with the detected Node.js version. Run `npm install` using the same Node.js binary.".to_string());
    }
    if hints.is_empty() && !stderr.is_empty() {
        hints.push("Inspect the sidecar stderr output above or run `node packages/core/dist/rpc/stdio-server.js` in a terminal to reproduce.".to_string());
    }
    hints
}

#[tauri::command]
async fn get_sidecar_diagnostics(
    app: tauri::AppHandle,
    state: State<'_, SidecarState>,
) -> Result<SidecarDiagnostics, String> {
    let shared = Arc::clone(&state.shared);
    let resource_dir = app.path().resource_dir().ok();

    tauri::async_runtime::spawn_blocking(move || {
        let (node_res, node_searched) = resolve_node_binary();
        let (sidecar_res, sidecar_searched) = resolve_sidecar_script(resource_dir.as_deref());

        let (node_bin, node_version, node_error) = match node_res {
            Ok((p, v)) => (Some(p.display().to_string()), Some(v), None),
            Err(e) => (None, None, Some(e)),
        };

        let (sidecar_path, sidecar_error) = match sidecar_res {
            Ok(p) => (Some(p.display().to_string()), None),
            Err(e) => (None, Some(e)),
        };

        let sidecar_running = shared
            .process
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let recent_stderr = collect_recent_stderr(&shared);
        let hints = build_hints(
            node_error.as_deref(),
            sidecar_error.as_deref(),
            &recent_stderr,
        );

        SidecarDiagnostics {
            node_bin,
            node_version,
            node_error,
            node_searched,
            sidecar_path,
            sidecar_error,
            sidecar_searched,
            sidecar_running,
            recent_stderr,
            hints,
        }
    })
    .await
    .map_err(|e| format!("Diagnostics task failed: {e}"))
}

#[tauri::command]
async fn rpc_call(
    method: String,
    params: Value,
    app: tauri::AppHandle,
    state: State<'_, SidecarState>,
) -> Result<Value, String> {
    let shared = Arc::clone(&state.shared);
    let resource_dir = app.path().resource_dir().ok();

    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = shared
            .process
            .lock()
            .map_err(|_| "Sidecar mutex poisoned".to_string())?;

        if guard.is_none() {
            *guard = Some(spawn_sidecar(resource_dir.as_deref())?);
        }

        let req_id = shared.next_id.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });

        let serialized = serde_json::to_string(&payload).map_err(|e| e.to_string())?;

        let io_result: Result<String, String> = {
            let proc = guard.as_mut().unwrap();
            if let Err(e) = writeln!(proc.stdin, "{serialized}") {
                Err(format!("Failed writing to stdio sidecar: {e}"))
            } else if let Err(e) = proc.stdin.flush() {
                Err(format!("Failed flushing stdio sidecar: {e}"))
            } else {
                let mut response_line = String::new();
                match proc.stdout.read_line(&mut response_line) {
                    Ok(0) => Err("Stdio sidecar exited before responding".to_string()),
                    Ok(_) => Ok(response_line),
                    Err(e) => Err(format!("Failed reading from stdio sidecar: {e}")),
                }
            }
        };

        let response_line = match io_result {
            Ok(line) => line,
            Err(msg) => {
                // Give stderr reader thread a brief moment to capture crash output
                std::thread::sleep(std::time::Duration::from_millis(80));
                let mut captured_stderr = Vec::new();
                if let Some(mut stale) = guard.take() {
                    if let Ok(lines) = stale.stderr_lines.lock() {
                        captured_stderr = lines.clone();
                    }
                    let _ = stale.child.kill();
                    let _ = stale.child.wait();
                }
                if !captured_stderr.is_empty() {
                    if let Ok(mut last) = shared.last_stderr.lock() {
                        *last = captured_stderr.clone();
                    }
                    return Err(format!("{msg}\nSidecar stderr:\n{}", captured_stderr.join("\n")));
                }
                return Err(msg);
            }
        };

        let resp: Value = serde_json::from_str(&response_line)
            .map_err(|e| format!("Invalid JSON-RPC response from sidecar: {e}"))?;

        if let Some(err) = resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("Unknown sidecar RPC error");
            return Err(msg.to_string());
        }

        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    })
    .await
    .map_err(|e| format!("Sidecar worker task panicked: {e}"))?
}

fn main() {
    let shared = Arc::new(SidecarInner {
        process: Mutex::new(None),
        last_stderr: Mutex::new(Vec::new()),
        next_id: AtomicU64::new(1),
    });

    tauri::Builder::default()
        .manage(SidecarState { shared })
        .invoke_handler(tauri::generate_handler![rpc_call, get_sidecar_diagnostics])
        .run(tauri::generate_context!())
        .expect("error while running Service Worker Security Auditor GUI");
}
