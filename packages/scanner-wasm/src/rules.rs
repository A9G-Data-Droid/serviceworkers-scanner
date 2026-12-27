use crate::types::{byte_offset_to_location, extract_snippet, ScanFinding};
use regex::Regex;
use std::sync::OnceLock;

struct RuleDef {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    severity: &'static str,
    weight: i32,
    all_of: Vec<Regex>,
    any_of: Vec<Regex>,
}

fn compiled_rules() -> &'static [RuleDef] {
    static RULES: OnceLock<Vec<RuleDef>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            RuleDef {
                id: "rule-shadow-worker-c2",
                title: "Shadow Workers C2 / Reverse-Proxy Service Worker signature",
                description: "Matches command-and-control polling, WebSocket relay, or remote script-eval proxy structures characteristic of Shadow Workers frameworks.",
                severity: "CRITICAL",
                weight: 55,
                all_of: vec![
                    Regex::new(r"(?i)\b(?:shadow[_-]?worker|c2[_-]?(?:url|host|server|poll)|command(?:Queue|Loop)|proxyFetch|evalPayload)\b").unwrap(),
                ],
                any_of: vec![],
            },
            RuleDef {
                id: "rule-shadow-worker-fetch-eval-loop",
                title: "Remote C2 fetch-and-eval polling loop",
                description: "Periodically fetches remote text payloads and executes them dynamically via global eval/Function.",
                severity: "CRITICAL",
                weight: 55,
                all_of: vec![
                    Regex::new(r#"\b(?:setInterval|addEventListener\s*\(\s*['"](?:push|fetch|message)['"])\b"#).unwrap(),
                ],
                // Require fetch() and a non-member global eval() / new Function(dynamicIdent) within 350 chars
                // (never match method calls like `obj.eval(x)` or unrelated `new Function("return this")` polyfills;
                // true standalone/aliased global eval/Function is already caught by OXC AST probe `sw-dynamic-eval`).
                any_of: vec![
                    Regex::new(r"(?s)\bfetch\s*\(.{0,350}[^.\w$]eval\s*\(").unwrap(),
                    Regex::new(r"(?s)\bfetch\s*\(.{0,350}\bnew\s+Function\s*\(\s*[A-Za-z_$]").unwrap(),
                ],
            },
            RuleDef {
                id: "rule-magecart-skimmer-pattern",
                title: "Magecart / payment form skimmer exfiltration pattern",
                description: "Detects credit card / billing form interception combined with encoded outbound exfiltration (e.g., btoa/JSON beacon).",
                severity: "CRITICAL",
                weight: 55,
                all_of: vec![
                    Regex::new(r"(?i)\b(?:cardNumber|cc_number|card_num|cvv|cvc|expiry|billing_address|creditcard)\b").unwrap(),
                    Regex::new(r"\b(?:btoa|encodeURIComponent|JSON\.stringify)\b").unwrap(),
                    Regex::new(r"\b(?:fetch|sendBeacon|WebSocket)\b").unwrap(),
                ],
                any_of: vec![],
            },
            RuleDef {
                id: "rule-push-adware-loader",
                title: "Push-notification adware / click-hijack loader pattern",
                description: "Matches known push-spam adware patterns (monetization click-tracking endpoints, aggressive showNotification/openWindow redirect chains).",
                severity: "HIGH",
                weight: 35,
                all_of: vec![
                    Regex::new(r"\bshowNotification\b").unwrap(),
                    Regex::new(r"\bopenWindow\b").unwrap(),
                    Regex::new(r"(?i)\b(?:clickid|subid|zoneid|popunder|propeller|pushground|richpush|adcash|monetag)\b").unwrap(),
                ],
                any_of: vec![],
            },
            RuleDef {
                id: "rule-base64-eval-chain",
                title: "Base64-decoded dynamic execution chain",
                description: "Decodes a base64 payload with `atob()` and passes it directly into `eval()` or `Function()`.",
                severity: "CRITICAL",
                weight: 50,
                all_of: vec![],
                any_of: vec![
                    Regex::new(r"(?:^|[^.\w$])(?:eval|Function)\s*\(\s*atob\s*\(").unwrap(),
                    Regex::new(r"(?s)\batob\s*\([^)]{16,}\)\s*.{0,80}(?:^|[^.\w$])(?:eval|new\s+Function)\s*\(").unwrap(),
                ],
            },
            RuleDef {
                id: "rule-wasm-miner-stub",
                title: "Known cryptominer stub / Stratum pool protocol markers",
                description: "Matches Stratum mining protocol RPC methods or CryptoNight/RandomX WASM miner identifiers.",
                severity: "CRITICAL",
                weight: 55,
                all_of: vec![],
                any_of: vec![
                    Regex::new(r"(?i)\b(?:stratum\+tcp|mining\.subscribe|mining\.authorize|mining\.submit|cryptonight_hash|randomx_calc_hash|coinhive\.min)\b").unwrap(),
                ],
            },
            RuleDef {
                id: "rule-obfuscator-self-defending",
                title: "Obfuscator self-defending / string-array rotator pattern",
                description: "Matches obfuscator.io string-array rotation (`_0x...` + shift loop) or regex self-defending trap.",
                severity: "HIGH",
                weight: 28,
                all_of: vec![],
                any_of: vec![
                    Regex::new(r"\(\(\(.+\)\+\)\+\)\+").unwrap(),
                    Regex::new(r"(?is)function\s+_0x[0-9a-f]{4,}\s*\(.{0,200}shift\s*\(\s*\)").unwrap(),
                ],
            },
            RuleDef {
                id: "rule-sw-cookie-theft-injection",
                title: "Injected script reading document.cookie or localStorage",
                description: "Service Worker constructs an injected <script> or synthetic Response reading `document.cookie` or `localStorage`.",
                severity: "HIGH",
                weight: 34,
                all_of: vec![
                    Regex::new(r"\brespondWith\b").unwrap(),
                ],
                any_of: vec![
                    Regex::new(r"(?is)<script[^>]*>[^<]{0,400}(?:document\.cookie|localStorage\.getItem)").unwrap(),
                    Regex::new(r"(?is)new\s+Response\s*\([^)]{0,400}(?:document\.cookie|localStorage\.getItem)").unwrap(),
                ],
            },
            RuleDef {
                id: "rule-eval-packer-stub",
                title: "Packed / non-alphanumeric JavaScript obfuscation stub",
                description: "Matches Dean Edwards `eval(function(p,a,c,k,e,d)...)` packers or JSFuck/JJEncode non-alphanumeric obfuscators.",
                severity: "HIGH",
                weight: 36,
                all_of: vec![],
                any_of: vec![
                    Regex::new(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)").unwrap(),
                    Regex::new(r"(?:\[\s*\]\s*\+\s*!\s*\[\s*\]|!\s*\[\s*\]\s*\+\s*\[\s*\]){3,}").unwrap(),
                ],
            },
            RuleDef {
                id: "rule-exfil-webhook-endpoint",
                title: "Hardcoded Discord/Telegram exfiltration webhook in Service Worker",
                description: "Service Worker contains a hardcoded Discord webhook or Telegram Bot API endpoint, a high-confidence indicator of credential/cookie stealer exfiltration.",
                severity: "CRITICAL",
                weight: 60,
                all_of: vec![],
                any_of: vec![
                    Regex::new(r"(?i)https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}").unwrap(),
                    Regex::new(r"(?i)https?://api\.telegram\.org/bot\d+:[A-Za-z0-9_-]{20,}").unwrap(),
                ],
            },
            RuleDef {
                id: "rule-fileless-blob-loader",
                title: "Fileless executable Blob URL script loader",
                description: "Constructs an in-memory JavaScript Blob via `URL.createObjectURL` and loads it into a worker or `importScripts()`.",
                severity: "HIGH",
                weight: 34,
                all_of: vec![
                    Regex::new(r"\bnew\s+Blob\s*\(").unwrap(),
                    Regex::new(r"\bcreateObjectURL\s*\(").unwrap(),
                    Regex::new(r"(?i)\b(?:importScripts|new\s+Worker|text/javascript|application/javascript)\b").unwrap(),
                ],
                any_of: vec![],
            },
            RuleDef {
                id: "rule-ext-csp-header-strip",
                title: "Extension stripping Content-Security-Policy / X-Frame-Options headers",
                description: "Removes security response headers (CSP / X-Frame-Options) via declarativeNetRequest or webRequest, commonly used by malicious extensions to enable script injection.",
                severity: "HIGH",
                weight: 38,
                all_of: vec![
                    Regex::new(r"(?i)\b(?:declarativeNetRequest|onHeadersReceived|modifyHeaders)\b").unwrap(),
                    Regex::new(r"(?i)content-security-policy|x-frame-options").unwrap(),
                    Regex::new(r"(?i)\b(?:remove|splice|filter)\b").unwrap(),
                ],
                any_of: vec![],
            },
        ]
    })
}

fn is_public_ipv4(ip: &str) -> bool {
    let parts: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    let (a, b) = (parts[0], parts[1]);
    if a == 127 || a == 0 || a == 10 {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    true
}

/// Runs linear-time ReDoS-proof Rust regex signature rules inside WASM.
pub fn run_signature_rules(script_url: &str, code: &str, stage: &str) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    for rule in compiled_rules() {
        let mut first_match = None;

        if !rule.all_of.is_empty() {
            if !rule.all_of.iter().all(|r| r.is_match(code)) {
                continue;
            }
            first_match = rule.all_of[0].find(code);
        }

        if !rule.any_of.is_empty() {
            let found = rule.any_of.iter().find_map(|r| r.find(code));
            if found.is_none() {
                continue;
            }
            if first_match.is_none() {
                first_match = found;
            }
        }

        let (loc, snippet, indicators) = match first_match {
            Some(m) => (
                Some(byte_offset_to_location(code, m.start(), m.end())),
                Some(extract_snippet(code, m.start(), m.end())),
                Some(vec![m.as_str().chars().take(120).collect()]),
            ),
            None => (None, None, None),
        };

        findings.push(ScanFinding {
            id: format!("rule-{stage}-{}", rule.id),
            rule_id: rule.id.to_string(),
            title: rule.title.to_string(),
            description: rule.description.to_string(),
            severity: rule.severity.to_string(),
            source: "rule".to_string(),
            weight: rule.weight,
            script_url: script_url.to_string(),
            location: loc,
            snippet,
            indicators,
            analyzed_stage: Some(stage.to_string()),
        });
    }

    // Raw public IPv4 HTTP/WebSocket endpoint check (without lookahead so regex stays strictly linear-time)
    static IP_URL_RE: OnceLock<Regex> = OnceLock::new();
    let ip_re = IP_URL_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:https?|wss?)://((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?:[/'"`]|$)"#).unwrap()
    });
    for cap in ip_re.captures_iter(code) {
        if let (Some(full), Some(ip_match)) = (cap.get(0), cap.get(1)) {
            if is_public_ipv4(ip_match.as_str()) {
                findings.push(ScanFinding {
                    id: format!("rule-{stage}-rule-raw-ip-c2-endpoint"),
                    rule_id: "rule-raw-ip-c2-endpoint".to_string(),
                    title: "Hardcoded raw IPv4 HTTP/WebSocket endpoint".to_string(),
                    description: "Service Worker communicates directly with a hardcoded public IPv4 address instead of a domain name.".to_string(),
                    severity: "HIGH".to_string(),
                    source: "rule".to_string(),
                    weight: 30,
                    script_url: script_url.to_string(),
                    location: Some(byte_offset_to_location(code, full.start(), full.end())),
                    snippet: Some(extract_snippet(code, full.start(), full.end())),
                    indicators: Some(vec![full.as_str().to_string()]),
                    analyzed_stage: Some(stage.to_string()),
                });
                break;
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_private_and_loopback_ipv4_but_flags_public_ipv4() {
        let private_code = r#"
            fetch("http://127.0.0.1:8080/api");
            fetch("http://10.0.0.5/api");
            fetch("http://192.168.1.10/api");
            fetch("http://172.16.0.1/api");
        "#;
        let private_findings = run_signature_rules("https://app.example/sw.js", private_code, "raw");
        assert!(!private_findings
            .iter()
            .any(|f| f.rule_id == "rule-raw-ip-c2-endpoint"));

        let public_code = r#"fetch("http://198.51.100.42:8443/cmd");"#;
        let public_findings = run_signature_rules("https://app.example/sw.js", public_code, "raw");
        assert!(public_findings
            .iter()
            .any(|f| f.rule_id == "rule-raw-ip-c2-endpoint"));
    }

    #[test]
    fn detects_exfil_webhooks_and_fileless_blob_loaders() {
        let code = r#"
            fetch("https://api.telegram.org/bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345/sendMessage");
            const b = new Blob(["importScripts('x')"], { type: "application/javascript" });
            importScripts(URL.createObjectURL(b));
        "#;
        let findings = run_signature_rules("https://app.example/sw.js", code, "raw");
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "rule-exfil-webhook-endpoint"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "rule-fileless-blob-loader"));
    }
}
