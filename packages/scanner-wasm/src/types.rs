use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeLocation {
    pub line: usize,
    pub column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub source: String,
    pub weight: i32,
    pub script_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<CodeLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indicators: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analyzed_stage: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptMetrics {
    pub size_bytes: usize,
    pub line_count: usize,
    pub avg_line_length: usize,
    pub max_line_length: usize,
    pub shannon_entropy: f64,
    pub string_density: f64,
    pub hex_escape_count: usize,
    pub unicode_escape_count: usize,
    pub detected_frameworks: Vec<String>,
    pub is_likely_minified: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzeScriptInput {
    pub script_url: String,
    pub registration_origin: String,
    pub code: String,
    #[serde(default = "default_true")]
    pub enable_deobfuscation: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzeScriptOutput {
    pub metrics: ScriptMetrics,
    pub deobfuscated_code: Option<String>,
    pub deobfuscation_applied: bool,
    pub findings: Vec<ScanFinding>,
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub background_triggers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeobfuscateInput {
    pub code: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeobfuscateOutput {
    pub code: String,
    pub changed: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SimpleCacheParseOutput {
    pub ok: bool,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_headers_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    pub stream1_offset: usize,
    pub stream1_length: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crc_valid: Option<bool>,
}

pub fn byte_offset_to_location(code: &str, start: usize, end: usize) -> CodeLocation {
    let safe_start = start.min(code.len());
    let safe_end = end.min(code.len());
    let prefix = &code[..safe_start];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(pos) => safe_start - pos - 1,
        None => safe_start,
    };
    let end_prefix = &code[..safe_end];
    let end_line = end_prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let end_col = match end_prefix.rfind('\n') {
        Some(pos) => safe_end - pos - 1,
        None => safe_end,
    };
    CodeLocation {
        line,
        column: col,
        end_line: Some(end_line),
        end_column: Some(end_col),
    }
}

pub fn extract_snippet(code: &str, start: usize, end: usize) -> String {
    let s = start.min(code.len());
    let e = end.min(code.len()).min(s.saturating_add(180));
    // Ensure valid UTF-8 char boundaries
    let mut cs = s;
    while cs > 0 && !code.is_char_boundary(cs) {
        cs -= 1;
    }
    let mut ce = e;
    while ce > cs && !code.is_char_boundary(ce) {
        ce -= 1;
    }
    code[cs..ce]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}
