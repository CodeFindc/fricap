use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use fricap_proto::Flow;

use crate::redact::templatize_path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointStat {
    pub host: String,
    pub method: String,
    pub path: String,
    pub count: usize,
    pub bytes: usize,
    pub statuses: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedEndpoint {
    pub before: EndpointStat,
    pub after: EndpointStat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub label_a: String,
    pub label_b: String,
    pub flows_a: usize,
    pub flows_b: usize,
    pub added: Vec<EndpointStat>,
    pub removed: Vec<EndpointStat>,
    pub changed: Vec<ChangedEndpoint>,
}

fn summarize(flows: &[Flow]) -> BTreeMap<(String, String, String), EndpointStat> {
    let mut map: BTreeMap<(String, String, String), EndpointStat> = BTreeMap::new();
    for flow in flows {
        let Some(ref req) = flow.request else {
            continue;
        };
        let host = flow.display_host();
        let path = url::Url::parse(&req.url)
            .map(|u| u.path().to_string())
            .unwrap_or_else(|_| req.url.split('?').next().unwrap_or("").to_string());
        let tmpl = templatize_path(&path);
        let key = (host.clone(), req.method.clone(), tmpl.clone());
        let st = map.entry(key).or_insert_with(|| EndpointStat {
            host,
            method: req.method.clone(),
            path: tmpl,
            count: 0,
            bytes: 0,
            statuses: BTreeMap::new(),
        });
        st.count += 1;
        st.bytes += flow.total_bytes();
        if let Some(ref resp) = flow.response {
            if resp.status_code > 0 {
                *st.statuses.entry(resp.status_code.to_string()).or_default() += 1;
            }
        }
    }
    map
}

pub fn diff_flows(
    label_a: &str,
    flows_a: &[Flow],
    label_b: &str,
    flows_b: &[Flow],
) -> DiffReport {
    let map_a = summarize(flows_a);
    let map_b = summarize(flows_b);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (k, b_stat) in &map_b {
        match map_a.get(k) {
            None => added.push(b_stat.clone()),
            Some(a_stat) if a_stat.count != b_stat.count || a_stat.statuses != b_stat.statuses => {
                changed.push(ChangedEndpoint {
                    before: a_stat.clone(),
                    after: b_stat.clone(),
                });
            }
            Some(_) => {}
        }
    }

    for (k, a_stat) in &map_a {
        if !map_b.contains_key(k) {
            removed.push(a_stat.clone());
        }
    }

    DiffReport {
        label_a: label_a.to_string(),
        label_b: label_b.to_string(),
        flows_a: flows_a.len(),
        flows_b: flows_b.len(),
        added,
        removed,
        changed,
    }
}
