pub mod binary;
pub mod deobfuscate;
pub mod probes;
pub mod rules;
pub mod triage;
pub mod types;

use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;
use std::collections::HashSet;

use crate::types::{
    AnalyzeScriptInput, AnalyzeScriptOutput, DeobfuscateInput, DeobfuscateOutput,
};

// Single-threaded WASM result buffer (zero host imports, zero threads)
thread_local! {
    static RESULT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn set_result(bytes: Vec<u8>) {
    RESULT_BUF.with(|b| {
        *b.borrow_mut() = bytes;
    });
}

#[no_mangle]
pub extern "C" fn wasm_alloc(size: usize) -> *mut u8 {
    let layout = match Layout::from_size_align(size.max(1), 1) {
        Ok(l) => l,
        Err(_) => return std::ptr::null_mut(),
    };
    unsafe { alloc(layout) }
}

#[no_mangle]
pub extern "C" fn wasm_dealloc(ptr: *mut u8, size: usize) {
    if ptr.is_null() {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(size.max(1), 1) {
        unsafe { dealloc(ptr, layout) };
    }
}

#[no_mangle]
pub extern "C" fn wasm_result_ptr() -> *const u8 {
    RESULT_BUF.with(|b| b.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn wasm_result_len() -> usize {
    RESULT_BUF.with(|b| b.borrow().len())
}

/// Core pure-Rust analysis pipeline executed completely inside the capability-free WASM sandbox:
///   Stage 1: Triage & framework fingerprinting
///   Stage 2: Pure-static OXC AST deobfuscator (ZERO JavaScript execution)
///   Stage 4: All 8 Service Worker AST probes (OXC AST visitor) on raw & deobfuscated code
///   Stage 5: Linear-time ReDoS-proof Rust regex signature rules on raw & deobfuscated code
pub fn analyze_script_native(input: &AnalyzeScriptInput) -> AnalyzeScriptOutput {
    let (metrics, mut findings, should_deob) = triage::analyze_triage(&input.script_url, &input.code);

    let (deob_code, deob_applied) = if input.enable_deobfuscation && should_deob {
        let (out, changed) = deobfuscate::deobfuscate_js(&input.code);
        if changed {
            (Some(out), true)
        } else {
            (None, false)
        }
    } else {
        (None, false)
    };

    let mut urls = HashSet::new();
    let mut ips = HashSet::new();
    let mut background_triggers = HashSet::new();

    // Probes + rules on raw code
    let raw_probes = probes::run_sw_probes(
        &input.script_url,
        &input.registration_origin,
        &input.code,
        "raw",
    );
    findings.extend(raw_probes.findings);
    urls.extend(raw_probes.urls);
    ips.extend(raw_probes.ips);
    background_triggers.extend(raw_probes.background_triggers);
    findings.extend(rules::run_signature_rules(
        &input.script_url,
        &input.code,
        "raw",
    ));

    // Probes + rules on statically deobfuscated code
    if let Some(ref deob) = deob_code {
        let deob_probes = probes::run_sw_probes(
            &input.script_url,
            &input.registration_origin,
            deob,
            "deobfuscated",
        );
        findings.extend(deob_probes.findings);
        urls.extend(deob_probes.urls);
        ips.extend(deob_probes.ips);
        background_triggers.extend(deob_probes.background_triggers);
        findings.extend(rules::run_signature_rules(
            &input.script_url,
            deob,
            "deobfuscated",
        ));
    }

    let mut sorted_bg_triggers: Vec<String> = background_triggers.into_iter().collect();
    sorted_bg_triggers.sort();

    AnalyzeScriptOutput {
        metrics,
        deobfuscated_code: deob_code,
        deobfuscation_applied: deob_applied,
        findings,
        urls: urls.into_iter().collect(),
        ips: ips.into_iter().collect(),
        background_triggers: sorted_bg_triggers,
    }
}

#[no_mangle]
pub extern "C" fn wasm_analyze_script(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() {
        set_result(b"null input pointer".to_vec());
        return 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let input: AnalyzeScriptInput = match serde_json::from_slice(slice) {
        Ok(v) => v,
        Err(e) => {
            set_result(format!("invalid JSON input: {e}").into_bytes());
            return 1;
        }
    };
    let output = analyze_script_native(&input);
    match serde_json::to_vec(&output) {
        Ok(bytes) => {
            set_result(bytes);
            0
        }
        Err(e) => {
            set_result(format!("serialization error: {e}").into_bytes());
            1
        }
    }
}

#[no_mangle]
pub extern "C" fn wasm_deobfuscate(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() {
        set_result(b"null input pointer".to_vec());
        return 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let input: DeobfuscateInput = match serde_json::from_slice(slice) {
        Ok(v) => v,
        Err(e) => {
            set_result(format!("invalid JSON input: {e}").into_bytes());
            return 1;
        }
    };
    let (code, changed) = deobfuscate::deobfuscate_js(&input.code);
    let output = DeobfuscateOutput { code, changed };
    match serde_json::to_vec(&output) {
        Ok(bytes) => {
            set_result(bytes);
            0
        }
        Err(e) => {
            set_result(format!("serialization error: {e}").into_bytes());
            1
        }
    }
}

#[no_mangle]
pub extern "C" fn wasm_parse_simple_cache(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() {
        set_result(b"null input pointer".to_vec());
        return 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let parsed = binary::parse_simple_cache_bytes(slice);
    match serde_json::to_vec(&parsed) {
        Ok(bytes) => {
            set_result(bytes);
            0
        }
        Err(e) => {
            set_result(format!("serialization error: {e}").into_bytes());
            1
        }
    }
}

#[no_mangle]
pub extern "C" fn wasm_decompress_snappy_framed(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() {
        set_result(b"null input pointer".to_vec());
        return 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    match binary::decompress_snappy_framed_bytes(slice) {
        Ok(bytes) => {
            set_result(bytes);
            0
        }
        Err(e) => {
            set_result(e.into_bytes());
            1
        }
    }
}
