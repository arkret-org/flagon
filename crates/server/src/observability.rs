//! Public query latency for each mounted Directory operation.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BOUNDS: [f64; 9] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];
const QUERY_OPS: &[&str] = &["search-realms", "resolve-realm"];

#[derive(Clone, Default)]
pub struct Metrics {
    responses: Arc<Mutex<BTreeMap<u16, u64>>>,
    rejected: Arc<Mutex<BTreeMap<&'static str, u64>>>,
    last_verification: Arc<Mutex<Option<i8>>>,
    query_latency: Arc<Mutex<BTreeMap<&'static str, QueryLatencyStats>>>,
}

#[derive(Clone, Copy, Default)]
struct QueryLatencyStats {
    buckets: [u64; BOUNDS.len()],
    sum_seconds: f64,
    count: u64,
}

impl Metrics {
    pub(crate) fn response(&self, status: u16) {
        *self.responses.lock().unwrap().entry(status).or_default() += 1;
    }

    pub(crate) fn increment(&self, reason: &'static str) {
        *self.rejected.lock().unwrap().entry(reason).or_default() += 1;
    }

    pub(crate) fn verification(&self, result: Option<bool>) {
        *self.last_verification.lock().unwrap() = Some(result.map(i8::from).unwrap_or(-1));
    }

    pub fn query_timer(&self, op: &'static str) -> QueryTimer {
        QueryTimer {
            metrics: self.clone(),
            op,
            started_at: Instant::now(),
        }
    }

    fn record_query_latency(&self, op: &'static str, elapsed: Duration) {
        let mut rows = self
            .query_latency
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stats = rows.entry(op).or_default();
        let seconds = elapsed.as_secs_f64();
        for (hits, bound) in stats.buckets.iter_mut().zip(BOUNDS) {
            if seconds <= bound {
                *hits += 1;
            }
        }
        stats.sum_seconds += seconds;
        stats.count += 1;
    }

    pub fn render_prometheus(&self) -> String {
        let rows = self
            .query_latency
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = String::from(
            "# HELP flagon_query_latency_seconds Realm query latency by operation.\n\
             # TYPE flagon_query_latency_seconds histogram\n",
        );
        for op in QUERY_OPS {
            let stats = rows.get(op).copied().unwrap_or_default();
            for (hits, bound) in stats.buckets.iter().zip(BOUNDS) {
                out.push_str(&format!(
                    "flagon_query_latency_seconds_bucket{{op=\"{op}\",le=\"{bound}\"}} {hits}
"
                ));
            }
            out.push_str(&format!(
                "flagon_query_latency_seconds_bucket{{op=\"{op}\",le=\"+Inf\"}} {}
\
                 flagon_query_latency_seconds_count{{op=\"{op}\"}} {}
\
                 flagon_query_latency_seconds_sum{{op=\"{op}\"}} {:.6}
",
                stats.count, stats.count, stats.sum_seconds,
            ));
        }
        out.push_str("# TYPE flagon_http_responses_total counter\n");
        for (code, count) in self.responses.lock().unwrap().iter() {
            out.push_str(&format!(
                "flagon_http_responses_total{{status=\"{code}\"}} {count}\n"
            ));
        }
        out.push_str("# TYPE flagon_rejections_total counter\n");
        for (reason, count) in self.rejected.lock().unwrap().iter() {
            out.push_str(&format!(
                "flagon_rejections_total{{reason=\"{reason}\"}} {count}\n"
            ));
        }
        if let Some(status) = *self.last_verification.lock().unwrap() {
            out.push_str(&format!("# TYPE flagon_audit_last_verification gauge\nflagon_audit_last_verification {status}\n"));
        }
        out
    }
}

pub struct QueryTimer {
    metrics: Metrics,
    op: &'static str,
    started_at: Instant,
}

impl Drop for QueryTimer {
    fn drop(&mut self) {
        self.metrics
            .record_query_latency(self.op, self.started_at.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mounted_realm_queries_are_exposed() {
        let metrics = Metrics::default();
        {
            let _timer = metrics.query_timer("search-realms");
        }
        let body = metrics.render_prometheus();
        assert!(body.contains("op=\"search-realms\""));
        assert!(body.contains("op=\"resolve-realm\""));
        assert!(body.contains("le=\"+Inf\"} 1"));
    }
}
