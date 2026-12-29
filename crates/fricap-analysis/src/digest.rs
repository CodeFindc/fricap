use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use fricap_proto::{Finding, Flow, Severity};

use crate::attribution::AttributionEngine;
use crate::redact::{templatize_path, value_shape};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostDigestRow {
    pub host: String,
    pub flows: usize,
    pub bytes: usize,
    pub owner: String,
    pub category: String,
    pub party: String,
    pub transports: Vec<String>,
    pub sdks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointDigestRow {
    pub flow_ref: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub count: usize,
    pub bytes: usize,
    pub status_codes: BTreeMap<String, usize>,
    pub body_keys: Vec<String>,
    pub sdks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkDigestRow {
    pub sdk: String,
    pub vendor: String,
    pub category: String,
    pub flows: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingClusterRow {
    pub severity: Severity,
    pub source: String,
    pub category: String,
    pub title: String,
    pub count: usize,
    pub sample_description: String,
    pub flow_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartyBreakdown {
    pub first_party_flows: usize,
    pub third_party_flows: usize,
    pub tracker_flows: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestReport {
    pub flows_total: usize,
    pub total_bytes: usize,
    pub party_breakdown: PartyBreakdown,
    pub protocols: BTreeMap<String, usize>,
    pub hosts: Vec<HostDigestRow>,
    pub endpoints: Vec<EndpointDigestRow>,
    pub sdks: Vec<SdkDigestRow>,
    pub findings_total: usize,
    pub findings_by_severity: BTreeMap<String, usize>,
    pub findings_by_category: BTreeMap<String, usize>,
    pub top_findings: Vec<FindingClusterRow>,
}

pub fn build_digest(
    flows: &[Flow],
    findings: &[Finding],
    attribution: &AttributionEngine,
) -> DigestReport {
    let all_hosts: Vec<String> = flows.iter().map(Flow::display_host).collect();
    let first_party = attribution.infer_first_party_domains(&all_hosts);

    let mut protocols: BTreeMap<String, usize> = BTreeMap::new();
    let mut host_map: BTreeMap<String, (usize, usize, BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut ep_map: BTreeMap<
        (String, String, String),
        (String, usize, usize, BTreeMap<String, usize>, BTreeSet<String>, BTreeSet<String>),
    > = BTreeMap::new();
    let mut sdk_map: BTreeMap<String, (String, String, usize, usize)> = BTreeMap::new();
    let mut party = PartyBreakdown {
        first_party_flows: 0,
        third_party_flows: 0,
        tracker_flows: 0,
    };
    let mut flow_id_to_ref: BTreeMap<String, String> = BTreeMap::new();

    let mut total_bytes = 0usize;

    for (idx, flow) in flows.iter().enumerate() {
        let fref = format!("f{}", idx + 1);
        flow_id_to_ref.insert(flow.flow_id.clone(), fref.clone());
        let bytes = flow.total_bytes();
        total_bytes += bytes;

        *protocols.entry(flow.display_protocol()).or_default() += 1;

        let host = flow.display_host();
        let pinfo = attribution.classify_host(&host, &first_party);
        match pinfo.party.as_str() {
            "first_party" => party.first_party_flows += 1,
            "tracker" => party.tracker_flows += 1,
            _ => party.third_party_flows += 1,
        }

        let h_entry = host_map.entry(host.clone()).or_default();
        h_entry.0 += 1;
        h_entry.1 += bytes;
        if let Some(ref tk) = flow.attribution.as_ref().and_then(|a| a.transport.as_ref()) {
            h_entry.2.insert(tk.kind.clone());
        }
        let sdk_name = flow
            .attribution
            .as_ref()
            .and_then(|a| a.originator.as_ref())
            .map(|o| (o.sdk.clone(), o.vendor.clone(), o.category.clone()));
        if let Some((ref name, ref vendor, ref cat)) = sdk_name {
            h_entry.3.insert(name.clone());
            let se = sdk_map
                .entry(name.clone())
                .or_insert_with(|| (vendor.clone(), cat.clone(), 0, 0));
            se.2 += 1;
            se.3 += bytes;
        }

        if let Some(ref req) = flow.request {
            let path = extract_path(&req.url);
            let tmpl = templatize_path(&path);
            let ep = ep_map
                .entry((host.clone(), req.method.clone(), tmpl))
                .or_insert_with(|| (fref, 0, 0, BTreeMap::new(), BTreeSet::new(), BTreeSet::new()));
            ep.1 += 1;
            ep.2 += bytes;
            if let Some(ref resp) = flow.response {
                if resp.status_code > 0 {
                    *ep.3.entry(resp.status_code.to_string()).or_default() += 1;
                }
            }
            if !req.body.is_empty() {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&req.body) {
                    if let Some(obj) = v.as_object() {
                        for (k, val) in obj.iter().take(12) {
                            let shape = match val {
                                serde_json::Value::String(s) => value_shape(s),
                                serde_json::Value::Number(n) => {
                                    if n.is_i64() { "int".into() } else { "float".into() }
                                }
                                serde_json::Value::Bool(_) => "bool".into(),
                                serde_json::Value::Array(_) => "array".into(),
                                serde_json::Value::Object(_) => "object".into(),
                                serde_json::Value::Null => "null".into(),
                            };
                            ep.4.insert(format!("{k}:{shape}"));
                        }
                    }
                }
            }
            if let Some((ref name, _, _)) = sdk_name {
                ep.5.insert(name.clone());
            }
        }
    }

    let mut hosts: Vec<HostDigestRow> = host_map
        .into_iter()
        .map(|(host, (cnt, bytes, trans, sdks))| {
            let info = attribution.classify_host(&host, &first_party);
            HostDigestRow {
                host,
                flows: cnt,
                bytes,
                owner: info.owner,
                category: info.category,
                party: info.party,
                transports: trans.into_iter().collect(),
                sdks: sdks.into_iter().collect(),
            }
        })
        .collect();
    hosts.sort_by(|a, b| b.flows.cmp(&a.flows).then_with(|| b.bytes.cmp(&a.bytes)));
    hosts.truncate(60);

    let mut endpoints: Vec<EndpointDigestRow> = ep_map
        .into_iter()
        .map(|((host, method, path), (flow_ref, count, bytes, status_codes, keys, sdks))| {
            EndpointDigestRow {
                flow_ref,
                host,
                method,
                path,
                count,
                bytes,
                status_codes,
                body_keys: keys.into_iter().collect(),
                sdks: sdks.into_iter().collect(),
            }
        })
        .collect();
    endpoints.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| b.bytes.cmp(&a.bytes)));
    endpoints.truncate(60);

    let mut sdks: Vec<SdkDigestRow> = sdk_map
        .into_iter()
        .map(|(sdk, (vendor, category, flows, bytes))| SdkDigestRow {
            sdk,
            vendor,
            category,
            flows,
            bytes,
        })
        .collect();
    sdks.sort_by(|a, b| b.flows.cmp(&a.flows));

    let mut findings_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings_by_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut clusters: BTreeMap<(String, String, String), (Severity, usize, String, BTreeSet<String>)> =
        BTreeMap::new();

    for f in findings {
        *findings_by_severity
            .entry(f.severity.as_str().to_string())
            .or_default() += 1;
        *findings_by_category
            .entry(f.category().to_string())
            .or_default() += 1;
        let key = (f.source.clone(), f.category().to_string(), f.title.clone());
        let entry = clusters
            .entry(key)
            .or_insert_with(|| (f.severity, 0, f.description.clone(), BTreeSet::new()));
        entry.1 += 1;
        if f.severity.rank() < entry.0.rank() {
            entry.0 = f.severity;
        }
        if let Some(rf) = flow_id_to_ref.get(&f.flow_id) {
            if entry.3.len() < 10 {
                entry.3.insert(rf.clone());
            }
        }
    }

    let mut top_findings: Vec<FindingClusterRow> = clusters
        .into_iter()
        .map(|((source, category, title), (severity, count, desc, refs))| FindingClusterRow {
            severity,
            source,
            category,
            title,
            count,
            sample_description: desc,
            flow_refs: refs.into_iter().collect(),
        })
        .collect();
    top_findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| b.count.cmp(&a.count))
    });
    top_findings.truncate(30);

    DigestReport {
        flows_total: flows.len(),
        total_bytes,
        party_breakdown: party,
        protocols,
        hosts,
        endpoints,
        sdks,
        findings_total: findings.len(),
        findings_by_severity,
        findings_by_category,
        top_findings,
    }
}

fn extract_path(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        return parsed.path().to_string();
    }
    url.split('?').next().unwrap_or(url).to_string()
}
