//! DNS answer cache used to attribute domains to live sockets.
//!
//! Entries come from the `Microsoft-Windows-DNS-Client` ETW listener. Lookups
//! are best effort: when an IP has no fresh entry, the caller shows the IP.

use std::collections::HashMap;
use std::net::IpAddr;

/// How long one DNS answer stays valid for attribution.
pub const DNS_TTL_MS: i64 = 10 * 60 * 1000;

#[derive(Debug, Clone)]
struct DnsEntry {
    domain: String,
    expires_ms: i64,
}

/// Maps a remote IP address to the domain that resolved to it.
#[derive(Debug, Default)]
pub struct DnsCache {
    entries: HashMap<String, DnsEntry>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts one IP to domain mapping with the given time to live.
    pub fn insert(&mut self, ip: &str, domain: &str, now_ms: i64, ttl_ms: i64) {
        let domain = domain.trim().trim_end_matches('.');
        if domain.is_empty() {
            return;
        }
        let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
            return;
        };
        self.entries.insert(
            parsed.to_string(),
            DnsEntry {
                domain: domain.to_string(),
                expires_ms: now_ms.saturating_add(ttl_ms),
            },
        );
    }

    /// Inserts every valid IP from one DNS query result. Returns the count.
    pub fn insert_result(&mut self, domain: &str, ips: &[String], now_ms: i64) -> usize {
        let mut count = 0;
        for ip in ips {
            let before = self.entries.len();
            self.insert(ip, domain, now_ms, DNS_TTL_MS);
            if self.entries.len() > before
                || self
                    .entries
                    .get(ip.trim())
                    .is_some_and(|entry| entry.domain == domain.trim().trim_end_matches('.'))
            {
                count += 1;
            }
        }
        count
    }

    /// Looks up the domain for an IP, ignoring expired entries.
    pub fn lookup(&self, ip: &str, now_ms: i64) -> Option<String> {
        let parsed = ip.trim().parse::<IpAddr>().ok()?;
        let entry = self.entries.get(&parsed.to_string())?;
        if entry.expires_ms <= now_ms {
            return None;
        }
        Some(entry.domain.clone())
    }

    /// Drops every expired entry.
    pub fn prune(&mut self, now_ms: i64) {
        self.entries.retain(|_, entry| entry.expires_ms > now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_answer_attributes_remote_ip_to_domain() {
        let mut cache = DnsCache::new();
        let ips = vec!["93.184.216.34".to_string(), "not-an-ip".to_string()];
        assert_eq!(cache.insert_result("Example.COM.", &ips, 1_000), 1);
        assert_eq!(
            cache.lookup("93.184.216.34", 2_000).as_deref(),
            Some("Example.COM")
        );
        assert_eq!(cache.lookup("203.0.113.1", 2_000), None);
    }

    #[test]
    fn expired_dns_entry_is_not_returned_and_prunes() {
        let mut cache = DnsCache::new();
        cache.insert("2001:db8::1", "v6.example.test", 1_000, 500);
        assert_eq!(
            cache.lookup("2001:db8::1", 1_200).as_deref(),
            Some("v6.example.test")
        );
        assert_eq!(cache.lookup("2001:db8::1", 1_500), None);
        cache.prune(1_500);
        assert_eq!(cache.lookup("2001:db8::1", 1_499), None);
    }
}
