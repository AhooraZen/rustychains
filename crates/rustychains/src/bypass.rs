use crate::error::{Result, RustyError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An IPv4 or IPv6 CIDR block for bypass (`localnet` / `--bypass`) matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        let (addr_str, prefix_str) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip = IpAddr::from_str(addr_str)
            .map_err(|_| RustyError::Config(format!("invalid CIDR address: {spec}")))?;

        match ip {
            IpAddr::V4(v4) => {
                let mask = match prefix_str {
                    None => u32::MAX,
                    Some(p) => {
                        if let Ok(bits) = p.parse::<u32>() {
                            if bits > 32 {
                                return Err(RustyError::Config(format!(
                                    "invalid IPv4 prefix length in {spec}"
                                )));
                            }
                            if bits == 0 {
                                0
                            } else {
                                u32::MAX << (32 - bits)
                            }
                        } else if let Ok(mask_ip) = Ipv4Addr::from_str(p) {
                            let mask = u32::from(mask_ip);
                            if mask != 0 && !(!mask).wrapping_add(1).is_power_of_two() {
                                return Err(RustyError::Config(format!(
                                    "non-contiguous IPv4 netmask in {spec}"
                                )));
                            }
                            mask
                        } else {
                            return Err(RustyError::Config(format!(
                                "invalid IPv4 netmask in {spec}"
                            )));
                        }
                    }
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let bits: u32 = match prefix_str {
                    None => 128,
                    Some(p) => p.parse().map_err(|_| {
                        RustyError::Config(format!("invalid IPv6 prefix length in {spec}"))
                    })?,
                };
                if bits > 128 {
                    return Err(RustyError::Config(format!(
                        "invalid IPv6 prefix length in {spec}"
                    )));
                }
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    #[inline]
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            _ => false,
        }
    }
}

/// Collection of CIDR and domain glob bypass rules.
#[derive(Debug, Clone, Default)]
pub struct BypassRules {
    cidrs: Vec<Cidr>,
    domains: Vec<String>,
}

impl BypassRules {
    /// Adds standard local/private LAN CIDRs so local services bypass the proxy automatically
    /// (DNS on port 53 is still intercepted before bypass checks to prevent DNS leaks).
    pub fn add_default_local_cidrs(&mut self) {
        for spec in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fe80::/10",
            "fc00::/7",
        ] {
            if let Ok(cidr) = Cidr::parse(spec) {
                self.cidrs.push(cidr);
            }
        }
    }

    pub fn add_cidr(&mut self, cidr: Cidr) {
        self.cidrs.push(cidr);
    }

    pub fn add_domain_glob(&mut self, pattern: impl Into<String>) {
        let normalized = pattern
            .into()
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !normalized.is_empty() {
            self.domains.push(normalized);
        }
    }

    #[inline]
    #[must_use]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let unmapped = unmap_ipv4(ip);
        self.cidrs
            .iter()
            .any(|c| c.contains(ip) || c.contains(unmapped))
    }

    #[inline]
    #[must_use]
    pub fn matches_domain(&self, domain: &str) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        let host = domain.trim_end_matches('.');
        self.domains
            .iter()
            .any(|pattern| glob_match_ascii_icase(pattern.as_bytes(), host.as_bytes()))
    }
}

/// Zero-allocation ASCII case-insensitive glob matcher (`*` and `?`).
#[inline]
fn glob_match_ascii_icase(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Checks if an IPv6 address is an IPv4-mapped address (`::ffff:a.b.c.d`).
#[inline]
#[must_use]
pub fn unmap_ipv4(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Returns true if the address is a loopback address (`127.0.0.0/8` or `::1`).
#[inline]
#[must_use]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match unmap_ipv4(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching_v4_and_v6() {
        let c4 = Cidr::parse("192.168.1.0/24").expect("valid v4 cidr");
        assert!(c4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))));
        assert!(!c4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));

        let c4_mask = Cidr::parse("10.0.0.0/255.0.0.0").expect("valid dotted mask");
        assert!(c4_mask.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))));
        assert!(!c4_mask.contains(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));

        let c6 = Cidr::parse("fc00::/7").expect("valid v6 cidr");
        assert!(c6.contains(IpAddr::V6(Ipv6Addr::from_str("fd12::1").expect("v6"))));
        assert!(!c6.contains(IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").expect("v6"))));
    }

    #[test]
    fn domain_glob_matching() {
        let mut rules = BypassRules::default();
        rules.add_domain_glob("*.local");
        rules.add_domain_glob("localhost");
        rules.add_domain_glob("api-?.internal.*");
        assert!(rules.matches_domain("printer.local"));
        assert!(rules.matches_domain("LOCALHOST."));
        assert!(rules.matches_domain("api-1.internal.corp"));
        assert!(!rules.matches_domain("api-12.internal.corp"));
        assert!(!rules.matches_domain("example.com"));
    }

    #[test]
    fn cidr_rejects_non_contiguous_netmask_and_matches_mapped_v4() {
        assert!(Cidr::parse("10.0.0.0/255.0.255.0").is_err());
        assert!(Cidr::parse("10.0.0.0/0.0.0.0").is_ok());

        let mut rules = BypassRules::default();
        rules.add_cidr(Cidr::parse("192.168.1.0/24").expect("valid cidr"));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 10).to_ipv6_mapped());
        assert!(rules.matches_ip(mapped));
    }

    #[test]
    fn domain_glob_trims_trailing_dots() {
        let mut rules = BypassRules::default();
        rules.add_domain_glob("*.example.com.");
        assert!(rules.matches_domain("sub.example.com"));
        assert!(rules.matches_domain("sub.example.com."));
    }
}
