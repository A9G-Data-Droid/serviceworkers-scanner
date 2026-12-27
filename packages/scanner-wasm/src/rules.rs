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
                description: "Periodically fetches remote text payloads and executes them dynamically via eval/Function.",
                severity: "CRITICAL",
                weight: 55,
                all_of: vec![
                    Regex::new(r#"\b(?:setInterval|addEventListener\s*\(\s*['"](?:push|fetch|message)['"])\b"#).unwrap(),
                    Regex::new(r"\bfetch\s*\(").unwrap(),
                    Regex::new(r"\b(?:eval|new\s+Function)\s*\(").unwrap(),
                ],
                any_of: vec![],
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
                    Regex::new(r"\b(?:eval|Function)\s*\(\s*atob\s*\(").unwrap(),
                    Regex::new(r"(?s)\batob\s*\([^)]{16,}\)\s*.{0,80}\b(?:eval|new\s+Function)\s*\(").unwrap(),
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
                description: "Service Worker contains embedded client-side payload strings referencing `document.cookie` or `localStorage` for injection into intercepted pages.",
                severity: "HIGH",
                weight: 34,
                all_of: vec![
                    Regex::new(r"\brespondWith\b").unwrap(),
                    Regex::new(r"document\.cookie|localStorage\.getItem").unwrap(),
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
