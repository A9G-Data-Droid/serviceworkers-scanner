use crate::types::{ScanFinding, ScriptMetrics};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

struct FrameworkSig {
    name: &'static str,
    patterns: Vec<Regex>,
}

fn framework_signatures() -> &'static [FrameworkSig] {
    static SIGS: OnceLock<Vec<FrameworkSig>> = OnceLock::new();
    SIGS.get_or_init(|| {
        vec![
            FrameworkSig {
                name: "Workbox",
                patterns: vec![
                    Regex::new(r"(?i)\bworkbox[-_]?(?:core|precaching|routing|strategies|expiration|sw)\b").unwrap(),
                    Regex::new(r"\b__WB_MANIFEST\b").unwrap(),
                    Regex::new(r"\bprecacheAndRoute\b").unwrap(),
                ],
            },
            FrameworkSig {
                name: "Firebase Messaging",
                patterns: vec![
                    Regex::new(r"\bfirebase\.messaging\b").unwrap(),
                    Regex::new(r"(?i)\bfirebase-messaging-sw\b").unwrap(),
                    Regex::new(r"\bonBackgroundMessage\b").unwrap(),
                ],
            },
            FrameworkSig {
                name: "OneSignal",
                patterns: vec![
                    Regex::new(r"\bOneSignalSDKWorker\b").unwrap(),
                    Regex::new(r"\bOneSignal\.SERVICE_WORKER\b").unwrap(),
                ],
            },
            FrameworkSig {
                name: "Angular NGSW",
                patterns: vec![
                    Regex::new(r"(?i)\bngsw-worker\b").unwrap(),
                    Regex::new(r"\bNGSW_VERSION\b").unwrap(),
                    Regex::new(r"\bDriverReadyState\b").unwrap(),
                ],
            },
            FrameworkSig {
                name: "Vite/Next PWA",
                patterns: vec![
                    Regex::new(r"\b__SW_MANIFEST\b").unwrap(),
                    Regex::new(r"(?i)\bnext-pwa\b").unwrap(),
                    Regex::new(r"(?i)\bvite-plugin-pwa\b").unwrap(),
                ],
            },
        ]
    })
}

pub fn compute_shannon_entropy(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in text.chars() {
        *freq.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let total_f = total as f64;
    let mut entropy = 0.0f64;
    for &count in freq.values() {
        let p = (count as f64) / total_f;
        entropy -= p * p.log2();
    }
    (entropy * 1000.0).round() / 1000.0
}

pub fn analyze_triage(script_url: &str, code: &str) -> (ScriptMetrics, Vec<ScanFinding>, bool) {
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    static UNI_RE: OnceLock<Regex> = OnceLock::new();
    static STR_RE: OnceLock<Regex> = OnceLock::new();
    static OBF_RE: OnceLock<Regex> = OnceLock::new();

    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"\\x[0-9a-fA-F]{2}").unwrap());
    let uni_re = UNI_RE.get_or_init(|| Regex::new(r"\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})").unwrap());
    let str_re = STR_RE.get_or_init(|| Regex::new(r#"(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#).unwrap());
    let obf_re = OBF_RE.get_or_init(|| {
        Regex::new(r#"(?i)_0x[0-9a-f]{4,}|eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,|\[\s*["']\\x|\b(?:atob|String\.fromCharCode)\s*\(|\[["'][a-z]+["']\s*\+\s*["'][a-z]+["']\]"#).unwrap()
    });

    let mut line_count = 0usize;
    let mut max_line_length = 0usize;
    for line in code.split('\n') {
        line_count += 1;
        let len = line.trim_end_matches('\r').chars().count();
        if len > max_line_length {
            max_line_length = len;
        }
    }
    let char_count = code.chars().count();
    let avg_line_length = if line_count > 0 {
        (char_count as f64 / line_count as f64).round() as usize
    } else {
        0
    };

    let shannon_entropy = compute_shannon_entropy(code);
    // Count ONLY printable-ASCII hex escapes (\x20..\x7e) — obfuscators hide identifiers/URLs
    // with printable ASCII escapes like "\x65\x76\x61\x6c", whereas binary protobuf/WASM/regex
    // tables legitimately require non-printable control/high bytes (\x00..\x1f, \x7f..\xff).
    let hex_escape_count = hex_re
        .find_iter(code)
        .filter(|m| {
            u8::from_str_radix(&m.as_str()[2..], 16)
                .map(|b| (0x20..=0x7e).contains(&b))
                .unwrap_or(false)
        })
        .count();
    // Count ONLY printable-ASCII unicode escapes (\u0020..\u007e) excluding standard JSON/HTML
    // XSS-safe escapes (\u003c '<', \u003e '>', \u0026 '&', \u003d '=', \u0027 '\'', \u0022 '"').
    // Non-ASCII \uXXXX escapes are typically legitimate i18n/emoji strings (e.g. \u201c, \u00ab).
    let unicode_escape_count = uni_re
        .find_iter(code)
        .filter(|m| {
            let s = m.as_str();
            let hex_part = s
                .trim_start_matches("\\u")
                .trim_start_matches('{')
                .trim_end_matches('}');
            let Ok(cp) = u32::from_str_radix(hex_part, 16) else {
                return false;
            };
            (0x20..=0x7e).contains(&cp)
                && !matches!(cp, 0x3c | 0x3e | 0x26 | 0x3d | 0x27 | 0x22)
        })
        .count();

    let total_str_chars: usize = str_re.find_iter(code).map(|m| m.as_str().len()).sum();
    let string_density = if !code.is_empty() {
        ((total_str_chars as f64 / code.len() as f64) * 1000.0).round() / 1000.0
    } else {
        0.0
    };

    let mut detected_frameworks = Vec::new();
    for fw in framework_signatures() {
        if fw.patterns.iter().any(|p| p.is_match(code)) {
            detected_frameworks.push(fw.name.to_string());
        }
    }

    let is_likely_minified = code.len() > 500 && avg_line_length > 250 && max_line_length > 500;

    let metrics = ScriptMetrics {
        size_bytes: code.len(),
        line_count,
        avg_line_length,
        max_line_length,
        shannon_entropy,
        string_density,
        hex_escape_count,
        unicode_escape_count,
        detected_frameworks,
        is_likely_minified,
    };

    let mut findings = Vec::new();
    let total_escapes = hex_escape_count + unicode_escape_count;
    // Scale by script size so a handful of escapes inside a 200 KB bundle doesn't false-positive,
    // while dense hex/unicode obfuscation in small or large payloads still triggers.
    let escape_density = if !code.is_empty() {
        (total_escapes as f64 * 4.0) / (code.len() as f64)
    } else {
        0.0
    };
    if (hex_escape_count >= 12 || unicode_escape_count >= 12)
        && (escape_density >= 0.015 || hex_escape_count >= 40)
    {
        findings.push(ScanFinding {
            id: format!("triage-escapes-{script_url}"),
            rule_id: "triage-heavy-string-escapes".to_string(),
            title: "Heavy hex/unicode string escaping".to_string(),
            description: format!(
                "Script contains {hex_escape_count} hex escapes and {unicode_escape_count} non-HTML unicode escapes (density {:.1}%), commonly used to hide payloads or API names.",
                escape_density * 100.0
            ),
            severity: if total_escapes >= 40 && escape_density >= 0.05 {
                "HIGH"
            } else {
                "MEDIUM"
            }
            .to_string(),
            source: "triage".to_string(),
            weight: if total_escapes >= 40 && escape_density >= 0.05 {
                22
            } else {
                12
            },
            script_url: script_url.to_string(),
            location: None,
            snippet: None,
            indicators: None,
            analyzed_stage: Some("raw".to_string()),
        });
    }

    if shannon_entropy >= 5.95 && code.len() >= 256 {
        findings.push(ScanFinding {
            id: format!("triage-entropy-{script_url}"),
            rule_id: "triage-high-entropy".to_string(),
            title: "High Shannon entropy payload".to_string(),
            description: format!(
                "Script Shannon entropy is {shannon_entropy:.2} bits/char (size {} bytes), indicating packed, encrypted, or heavily encoded data.",
                metrics.size_bytes
            ),
            severity: if shannon_entropy >= 6.4 { "MEDIUM" } else { "LOW" }.to_string(),
            source: "triage".to_string(),
            weight: if shannon_entropy >= 6.4 { 14 } else { 7 },
            script_url: script_url.to_string(),
            location: None,
            snippet: None,
            indicators: None,
            analyzed_stage: Some("raw".to_string()),
        });
    }

    let should_deobfuscate = (obf_re.is_match(code)
        || hex_escape_count >= 4
        || unicode_escape_count >= 4
        || shannon_entropy >= 5.75)
        && code.len() <= 2 * 1024 * 1024;

    (metrics, findings, should_deobfuscate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_non_printable_binary_and_html_escapes_but_flags_ascii_obfuscation() {
        let benign = format!(
            "const bin = \"{}\"; const html = \"\\u003cdiv\\u003e\\u0026\\u003d\";",
            "\\x00\\x01\\x80\\xff".repeat(30)
        );
        let (metrics, findings, _) = analyze_triage("https://app.example/sw.js", &benign);
        assert_eq!(metrics.hex_escape_count, 0);
        assert_eq!(metrics.unicode_escape_count, 0);
        assert!(findings.is_empty());

        let obf = "const s = \"\\x65\\x76\\x61\\x6c\\x65\\x76\\x61\\x6c\\x65\\x76\\x61\\x6c\\x65\\x76\\x61\\x6c\";";
        let (obf_metrics, obf_findings, should_deob) =
            analyze_triage("https://evil.example/sw.js", obf);
        assert_eq!(obf_metrics.hex_escape_count, 16);
        assert!(should_deob);
        assert!(obf_findings
            .iter()
            .any(|f| f.rule_id == "triage-heavy-string-escapes"));
    }

    #[test]
    fn detects_known_pwa_frameworks() {
        let code = "workbox.precaching.precacheAndRoute(__WB_MANIFEST); firebase.messaging();";
        let (metrics, _, _) = analyze_triage("https://app.example/sw.js", code);
        assert!(metrics.detected_frameworks.contains(&"Workbox".to_string()));
        assert!(metrics
            .detected_frameworks
            .contains(&"Firebase Messaging".to_string()));
    }
}
