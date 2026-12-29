use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use fricap_proto::{AttributionOriginator, AttributionTransport, Flow, FlowAttribution};

#[derive(Debug, Clone, Deserialize)]
struct SdkEntry {
    sdk: String,
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    _transport_kind: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TrackerEntry {
    owner: String,
    #[serde(default)]
    category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPartyInfo {
    pub host: String,
    pub registrable_domain: String,
    pub owner: String,
    pub category: String,
    pub party: String, // "first_party" | "third_party" | "tracker" | "unknown"
}

pub struct AttributionEngine {
    sdk_entries: Vec<(String, SdkEntry)>,
    trackers: BTreeMap<String, TrackerEntry>,
    psl_rules: BTreeSet<String>,
    chromium_browsers: Vec<String>,
}

impl Default for AttributionEngine {
    fn default() -> Self {
        Self::empty()
    }
}

impl AttributionEngine {
    pub fn empty() -> Self {
        Self {
            sdk_entries: Vec::new(),
            trackers: BTreeMap::new(),
            psl_rules: BTreeSet::new(),
            chromium_browsers: Vec::new(),
        }
    }

    /// Loads upstream `sdk_signatures.json`, `trackers.json`, and `public_suffix_list.dat`
    /// from a directory (e.g. `/data/adb/modules/fricap/share/fritap` or `assets/fritap`).
    pub fn load_from_dir(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref();
        let mut engine = Self::empty();

        if let Ok(raw) = fs::read_to_string(dir.join("sdk_signatures.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(arr) = v.get("chromium_browser_packages").and_then(Value::as_array) {
                    engine.chromium_browsers = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                        .collect();
                }
                if let Some(obj) = v.get("entries").and_then(Value::as_object) {
                    for (k, entry_val) in obj {
                        if let Ok(entry) = serde_json::from_value::<SdkEntry>(entry_val.clone()) {
                            engine.sdk_entries.push((k.clone(), entry));
                        }
                    }
                    // Match longest/most-specific signature first.
                    engine.sdk_entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
                }
            }
        }

        if let Ok(raw) = fs::read_to_string(dir.join("trackers.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(obj) = v.get("entries").and_then(Value::as_object) {
                    for (k, entry_val) in obj {
                        if let Ok(entry) = serde_json::from_value::<TrackerEntry>(entry_val.clone()) {
                            engine.trackers.insert(k.to_ascii_lowercase(), entry);
                        }
                    }
                }
            }
        }

        if let Ok(raw) = fs::read_to_string(dir.join("public_suffix_list.dat")) {
            for line in raw.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with("//") || l.starts_with('!') || l.starts_with('*') {
                    continue;
                }
                engine.psl_rules.insert(l.to_ascii_lowercase());
            }
        }

        engine
    }

    pub fn sdk_count(&self) -> usize {
        self.sdk_entries.len()
    }

    pub fn tracker_count(&self) -> usize {
        self.trackers.len()
    }

    /// Computes registrable domain (eTLD+1) using Public Suffix List fallback.
    pub fn registrable_domain(&self, host: &str) -> String {
        let clean = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
            return clean;
        }
        let labels: Vec<&str> = clean.split('.').collect();
        if labels.len() <= 2 {
            return clean;
        }
        // Check 2-label suffix (e.g. co.uk, com.cn)
        let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if self.psl_rules.contains(&last2) && labels.len() >= 3 {
            return format!("{}.{last2}", labels[labels.len() - 3]);
        }
        last2
    }

    pub fn lookup_tracker(&self, host: &str) -> Option<(String, String)> {
        let clean = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        let mut cursor = clean.as_str();
        loop {
            if let Some(t) = self.trackers.get(cursor) {
                return Some((t.owner.clone(), t.category.clone()));
            }
            if let Some(pos) = cursor.find('.') {
                cursor = &cursor[pos + 1..];
            } else {
                break;
            }
        }
        None
    }

    pub fn infer_first_party_domains(&self, hosts: &[String]) -> BTreeSet<String> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for h in hosts {
            if self.lookup_tracker(h).is_some() {
                continue;
            }
            let reg = self.registrable_domain(h);
            if !reg.is_empty() && reg.parse::<std::net::IpAddr>().is_err() {
                *counts.entry(reg).or_default() += 1;
            }
        }
        let max_cnt = counts.values().copied().max().unwrap_or(0);
        if max_cnt == 0 {
            return BTreeSet::new();
        }
        let threshold = (max_cnt + 1) / 2;
        counts
            .into_iter()
            .filter(|(_, c)| *c >= threshold)
            .map(|(d, _)| d)
            .collect()
    }

    pub fn classify_host(&self, host: &str, first_party: &BTreeSet<String>) -> HostPartyInfo {
        let reg = self.registrable_domain(host);
        if first_party.contains(&reg) {
            return HostPartyInfo {
                host: host.to_string(),
                registrable_domain: reg,
                owner: "First-Party".to_string(),
                category: "first_party".to_string(),
                party: "first_party".to_string(),
            };
        }
        if let Some((owner, cat)) = self.lookup_tracker(host) {
            let party = if matches!(
                cat.as_str(),
                "advertising" | "analytics" | "attribution" | "tag_manager" | "social"
            ) {
                "tracker"
            } else {
                "third_party"
            };
            return HostPartyInfo {
                host: host.to_string(),
                registrable_domain: reg,
                owner,
                category: cat,
                party: party.to_string(),
            };
        }
        HostPartyInfo {
            host: host.to_string(),
            registrable_domain: reg,
            owner: "Unknown".to_string(),
            category: "unknown".to_string(),
            party: "third_party".to_string(),
        }
    }

    /// Resolves transport kind & SDK originator onto a `Flow` (if not already higher-ranked).
    pub fn enrich_flow(&self, flow: &mut Flow) {
        let lib = flow
            .tls
            .as_ref()
            .map(|t| t.library.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                flow.caller_stack
                    .as_ref()
                    .map(|c| c.transport_module.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("");

        let transport_kind = self.classify_transport(lib, &flow.package_name);
        let transport = if !lib.is_empty() {
            Some(AttributionTransport {
                module: lib.to_string(),
                kind: transport_kind.clone(),
            })
        } else {
            None
        };

        let mut originator: Option<AttributionOriginator> = None;
        let mut confidence: Option<String> = None;
        let mut source: Option<String> = None;

        if let Some(ref stack) = flow.caller_stack {
            // Check Java frames first (higher precision)
            for jf in &stack.java_frames {
                if let Some((_, entry)) = self
                    .sdk_entries
                    .iter()
                    .find(|(pat, e)| e.category != "transport" && jf.contains(pat.as_str()))
                {
                    originator = Some(AttributionOriginator {
                        sdk: entry.sdk.clone(),
                        vendor: entry.vendor.clone(),
                        category: entry.category.clone(),
                    });
                    confidence = Some("high".to_string());
                    source = Some("java-request".to_string());
                    break;
                }
            }
            // Native stack fallback
            if originator.is_none() {
                for nf in &stack.native_frames {
                    let hay = format!("{} {}", nf.module, nf.symbol);
                    if let Some((_, entry)) = self
                        .sdk_entries
                        .iter()
                        .find(|(pat, e)| e.category != "transport" && hay.contains(pat.as_str()))
                    {
                        originator = Some(AttributionOriginator {
                            sdk: entry.sdk.clone(),
                            vendor: entry.vendor.clone(),
                            category: entry.category.clone(),
                        });
                        confidence = Some(if transport_kind == "libsignal" {
                            "high".to_string()
                        } else {
                            "medium".to_string()
                        });
                        source = Some("native-stack".to_string());
                        break;
                    }
                }
            }
        }

        if transport.is_some() || originator.is_some() {
            let attr = flow.attribution.get_or_insert_with(FlowAttribution::default);
            if attr.transport.is_none() {
                attr.transport = transport;
            }
            if attr.originator.is_none() && originator.is_some() {
                attr.originator = originator;
                attr.confidence = confidence;
                attr.source = source;
            }
        }
    }

    fn classify_transport(&self, module: &str, package_name: &str) -> String {
        let lower = module.to_ascii_lowercase();
        if lower.contains("flutter") {
            return "flutter".to_string();
        }
        if lower.contains("httpengine") {
            return "httpengine".to_string();
        }
        if lower.contains("cronet") {
            if lower.contains("gms") || lower.contains("dynamite") {
                return "gms-cronet".to_string();
            }
            return "cronet".to_string();
        }
        if lower.contains("libmonochrome") || lower.contains("libchrome") || lower.contains("libwebviewchromium") {
            let pkg = package_name.split(':').next().unwrap_or(package_name).to_ascii_lowercase();
            let is_browser = self.chromium_browsers.iter().any(|p| {
                if let Some(prefix) = p.strip_suffix('*') {
                    pkg.starts_with(prefix)
                } else {
                    pkg == *p
                }
            });
            return if is_browser {
                "chrome".to_string()
            } else {
                "webview".to_string()
            };
        }
        if lower.contains("libsignal") {
            return "libsignal".to_string();
        }
        "other".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_first_party_and_classifies_transport() {
        let eng = AttributionEngine::empty();
        assert_eq!(eng.registrable_domain("api.example.com:443"), "example.com");
        assert_eq!(eng.classify_transport("libflutter.so", "com.test"), "flutter");
        assert_eq!(eng.classify_transport("/apex/gms/libcronet.so", "com.test"), "gms-cronet");
    }
}
