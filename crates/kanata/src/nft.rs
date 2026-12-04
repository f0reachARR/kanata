//! Generating the nftables rules that send clients' traffic to the proxy.
//!
//! The proxy never applies them itself (it does not run as root), and does not check what is
//! loaded: they are a reference that the operator or the caller adapts and applies. All TCP from clients goes to the proxy, whatever the port: whether a port is allowed is
//! decided by the proxy's rules, which change at run time. nftables drops what the proxy never
//! handles: UDP other than DNS (QUIC included), protocols other than TCP and UDP, IPv6 when no
//! IPv6 range is configured, DNS over TLS, and clients' connections to the proxy host's other
//! services (the admin API, metrics).
//!
//! Client packets always go through chains that end with drop. The base chains' own policy
//! ([`Policy`]) applies to the host's other traffic: nftables evaluates the base chains of every
//! table on a hook, and a drop in any of them is final, so `policy drop` in kanata's table drops
//! traffic other tables accept. It is only for hosts or namespaces dedicated to the proxy.

use std::fmt::Write as _;
use std::net::SocketAddr;

use anyhow::{Result, bail};
use ipnet::IpNet;
use kanata_policy::DnsMode;

use crate::settings::{Interception, Settings};

/// The firewall mark and routing table used with `TPROXY`.
pub const TPROXY_MARK: u32 = 0x6b61;
pub const TPROXY_TABLE: u32 = 0x6b61;

pub struct Input<'a> {
    pub settings: &'a Settings,
    /// Client source ranges.
    pub sources: Vec<IpNet>,
    /// Interfaces clients arrive on (optional; used to drop their IPv6 and other traffic).
    pub interfaces: Vec<String>,
    /// The policy of the base chains (the host's other traffic).
    pub policy: Policy,
    /// With [`Policy::Drop`]: TCP ports of the host's own services that stay reachable from
    /// other sources than clients (for example 22).
    pub allow_input: Vec<u16>,
}

/// The default of the base input and forward chains.
/// An address family of the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    const ALL: [Self; 2] = [Self::V4, Self::V6];

    /// Matches a client packet.
    fn client_match(self) -> &'static str {
        match self {
            Self::V4 => "ip saddr @clients4",
            Self::V6 => "ip6 saddr @clients6",
        }
    }

    fn nfproto(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

/// The family's name in nft (`tproxy ip to ...`).
impl std::fmt::Display for Family {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::V4 => "ip",
            Self::V6 => "ip6",
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Policy {
    /// Accept the host's other traffic: clients' traffic is still dropped unless handled. Safe
    /// on a host that also runs other services or firewalls.
    #[default]
    Accept,
    /// Drop everything not explicitly accepted, on the whole host: for a host or network
    /// namespace dedicated to the proxy. A drop here overrides accepts of other tables.
    Drop,
}

fn port(addrs: &[SocketAddr]) -> Option<u16> {
    addrs.first().map(|a| a.port())
}

fn set(out: &mut String, name: &str, kind: &str, items: &[impl std::fmt::Display]) {
    let _ = writeln!(out, "  set {name} {{");
    let _ = writeln!(out, "    type {kind}");
    let _ = writeln!(out, "    flags interval");
    if !items.is_empty() {
        let items: Vec<String> = items.iter().map(ToString::to_string).collect();
        let _ = writeln!(out, "    elements = {{ {} }}", items.join(", "));
    }
    let _ = writeln!(out, "  }}");
}

/// The nftables script (`nft -f`).
pub fn generate(input: &Input<'_>) -> Result<String> {
    let s = input.settings;
    let interception = s.listen.interception;
    if interception == Interception::None {
        bail!("listen.interception is \"none\": there is nothing to redirect");
    }
    if input.sources.is_empty() && input.interfaces.is_empty() {
        bail!(
            "no client sources: give --source or --interface (or, in static mode, clients in the configuration file)"
        );
    }
    let http = port(&s.listen.http);
    let https = port(&s.listen.https);
    let transparent = port(&s.listen.transparent);
    let dns = (s.dns.mode != DnsMode::Off)
        .then(|| port(&s.dns.listen))
        .flatten();
    if interception == Interception::Tproxy && transparent.is_none() {
        bail!("tproxy needs a listen.transparent listener");
    }
    // Interval sets refuse overlapping elements, and client ranges may nest (the longest match
    // wins): merge them first.
    let (v4, v6): (Vec<IpNet>, Vec<IpNet>) = IpNet::aggregate(&input.sources)
        .into_iter()
        .partition(|n| matches!(n, IpNet::V4(_)));
    let ifaces: Vec<String> = input
        .interfaces
        .iter()
        .map(|i| format!("\"{i}\""))
        .collect();

    let mut out = String::new();
    // Writes one line (writing to a `String` cannot fail).
    macro_rules! w {
        ($($arg:tt)*) => {
            let _ = writeln!(out, $($arg)*);
        };
    }
    w!("#!/usr/sbin/nft -f");
    w!("# Generated by `kanata nft-rules` ({interception:?} interception).");
    w!("table inet kanata");
    w!("delete table inet kanata");
    w!("table inet kanata {{");
    set(&mut out, "clients4", "ipv4_addr", &v4);
    set(&mut out, "clients6", "ipv6_addr", &v6);
    set(&mut out, "client_ifaces", "ifname", &ifaces);
    let families: &[Family] = if s.dns.range6.is_some() {
        &Family::ALL
    } else {
        &[Family::V4]
    };
    // What to intercept per family: the client sources, and everything arriving on the client
    // interfaces.
    let intercepted = |family: Family| -> Vec<String> {
        let mut out = vec![family.client_match().to_string()];
        if !ifaces.is_empty() {
            let nfproto = family.nfproto();
            out.push(format!("iifname @client_ifaces meta nfproto {nfproto}"));
        }
        out
    };

    // DNS and TCP to the proxy.
    w!("  chain prerouting_nat {{");
    w!("    type nat hook prerouting priority dstnat; policy accept;");
    for m in families.iter().flat_map(|&f| intercepted(f)) {
        if let Some(dns) = dns {
            w!("    {m} meta l4proto {{ udp, tcp }} th dport 53 redirect to :{dns}");
        }
        if interception == Interception::Redirect {
            if let Some(p) = http {
                w!("    {m} tcp dport 80 redirect to :{p}");
            }
            if let Some(p) = https {
                w!("    {m} tcp dport 443 redirect to :{p}");
            }
            if let Some(p) = transparent {
                w!("    {m} meta l4proto tcp redirect to :{p}");
            }
        }
    }
    w!("  }}");
    if interception == Interception::Tproxy {
        let p = transparent.expect("checked");
        w!("  chain prerouting_tproxy {{");
        w!("    type filter hook prerouting priority mangle; policy accept;");
        for &f in families {
            for m in intercepted(f) {
                w!(
                    "    {m} meta l4proto tcp tproxy {f} to :{p} meta mark set {TPROXY_MARK:#x} accept"
                );
            }
        }
        w!("  }}");
    }

    // What reaches the proxy host from clients: only the listeners.
    let mut tcp_ports: Vec<u16> = [http, https, transparent].into_iter().flatten().collect();
    if let Some(d) = dns {
        tcp_ports.push(d);
    }
    tcp_ports.sort_unstable();
    tcp_ports.dedup();
    let list = |ports: &[u16]| {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let drop_policy = input.policy == Policy::Drop;
    // Every client packet goes through a client chain that ends with drop: for clients the
    // default is always to drop. The base chains' policy only decides the host's other traffic.
    w!("  chain from_client_input {{");
    if !tcp_ports.is_empty() {
        w!("    tcp dport {{ {} }} accept", list(&tcp_ports));
    }
    if let Some(d) = dns {
        w!("    udp dport {d} accept");
    }
    if interception == Interception::Tproxy {
        w!("    meta mark {TPROXY_MARK:#x} accept");
    }
    // Neighbour discovery (IPv6 has no ARP), and ICMP errors about connections (path MTU). A
    // client must never become the host's router: its advertisements and redirects are dropped.
    w!("    icmpv6 type {{ nd-router-advert, nd-redirect }} drop");
    w!("    icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept");
    w!("    ct state related meta l4proto {{ icmp, ipv6-icmp }} accept");
    w!("    drop");
    w!("  }}");
    w!("  chain from_client_forward {{");
    if dns.is_none() {
        w!("    # dns.mode = \"off\": DNS is managed elsewhere and passes.");
        w!("    meta l4proto {{ udp, tcp }} th dport 53 accept");
    }
    // TCP and DNS went to the proxy; the rest (other UDP including QUIC, DNS over TLS, other
    // protocols) is dropped.
    w!("    drop");
    w!("  }}");

    let policy = if drop_policy { "drop" } else { "accept" };
    w!("  chain input {{");
    w!("    type filter hook input priority filter; policy {policy};");
    // The host's own traffic, also to its own address inside a client range (a client cannot
    // send on the loopback interface).
    w!("    iif lo accept");
    // Replies from clients to connections the host opened (health checks, SSH into a VM). Only
    // the reply direction: a connection a client opened before these rules stays cut.
    w!("    ct direction reply ct state established,related accept");
    if !ifaces.is_empty() && s.dns.range6.is_none() {
        w!("    iifname @client_ifaces meta nfproto ipv6 drop");
    }
    for f in Family::ALL {
        w!("    {} jump from_client_input", f.client_match());
    }
    if ifaces.is_empty() {
        // Without client interfaces, a client's IPv6 link-local address is in no client set.
        // Every host has one, so TCP from any link-local address is treated as a client's (only
        // the listeners). ICMPv6 and UDP are not: the network's router advertisements and DHCPv6
        // replies come from link-local addresses too.
        w!("    ip6 saddr fe80::/10 meta l4proto tcp jump from_client_input");
    } else {
        w!("    iifname @client_ifaces jump from_client_input");
    }
    if drop_policy {
        w!("    ct state established,related accept");
        if !input.allow_input.is_empty() {
            w!("    tcp dport {{ {} }} accept", list(&input.allow_input));
        }
        w!("    meta l4proto {{ icmp, ipv6-icmp }} accept");
    }
    w!("  }}");

    w!("  chain forward {{");
    w!("    type filter hook forward priority filter; policy {policy};");
    // Replies from clients to connections opened from elsewhere (published ports).
    w!("    ct direction reply ct state established,related accept");
    for f in Family::ALL {
        w!("    {} jump from_client_forward", f.client_match());
    }
    if !ifaces.is_empty() {
        w!("    iifname @client_ifaces jump from_client_forward");
    }
    if drop_policy {
        w!("    ct state established,related accept");
    }
    w!("  }}");
    w!("}}");
    Ok(out)
}

/// The routing commands `TPROXY` needs (empty for `redirect`).
pub fn routes(settings: &Settings) -> String {
    if settings.listen.interception != Interception::Tproxy {
        return String::new();
    }
    let mut out = String::new();
    // Writes one line (writing to a `String` cannot fail).
    macro_rules! w {
        ($($arg:tt)*) => {
            let _ = writeln!(out, $($arg)*);
        };
    }
    w!("ip rule add fwmark {TPROXY_MARK:#x} lookup {TPROXY_TABLE}");
    w!("ip route add local 0.0.0.0/0 dev lo table {TPROXY_TABLE}");
    if settings.dns.range6.is_some() {
        w!("ip -6 rule add fwmark {TPROXY_MARK:#x} lookup {TPROXY_TABLE}");
        w!("ip -6 route add local ::/0 dev lo table {TPROXY_TABLE}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(text: &str) -> Settings {
        toml::from_str(&format!("state_dir = \"/tmp/x\"\n{text}")).unwrap()
    }

    #[test]
    fn redirects_tcp_and_dns() {
        let s = settings(
            r#"
[listen]
http = ["0.0.0.0:8080"]
https = ["0.0.0.0:8443"]
transparent = ["0.0.0.0:8000"]
[dns]
mode = "fake-ip"
listen = ["0.0.0.0:5353"]
"#,
        );
        let script = generate(&Input {
            settings: &s,
            sources: vec!["10.250.0.0/16".parse().unwrap()],
            interfaces: vec!["tap*".into()],
            policy: Policy::Accept,
            allow_input: vec![],
        })
        .unwrap();
        assert!(script.contains("elements = { 10.250.0.0/16 }"));
        // Nested and adjacent ranges are merged.
        let merged = generate(&Input {
            settings: &s,
            sources: [
                "10.250.0.0/16",
                "10.250.0.4/30",
                "10.251.0.0/16",
                "fd00::1/128",
            ]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect(),
            interfaces: vec![],
            policy: Policy::Accept,
            allow_input: vec![],
        })
        .unwrap();
        assert!(merged.contains("elements = { 10.250.0.0/15 }"), "{merged}");
        assert!(merged.contains("elements = { fd00::1/128 }"), "{merged}");
        // Without interfaces, TCP from link-local addresses (in no client set) is a client's.
        assert!(merged.contains("ip6 saddr fe80::/10 meta l4proto tcp jump from_client_input"));
        assert!(!script.contains("fe80::/10"));
        assert!(script.contains("ip saddr @clients4 tcp dport 80 redirect to :8080"));
        assert!(script.contains("ip saddr @clients4 meta l4proto tcp redirect to :8000"));
        // Everything arriving on the client interfaces is intercepted too.
        assert!(
            script.contains(
                "iifname @client_ifaces meta nfproto ipv4 tcp dport 443 redirect to :8443"
            )
        );
        assert!(script.contains(
            "iifname @client_ifaces meta nfproto ipv4 meta l4proto { udp, tcp } th dport 53 redirect to :5353"
        ));
        // IPv6 only with dns.range6.
        assert!(!script.contains("meta nfproto ipv6 tcp"));
        assert!(script.contains("th dport 53 redirect to :5353"));
        assert!(script.contains("tcp dport { 5353, 8000, 8080, 8443 } accept"));
        assert!(script.contains("ip saddr @clients4 jump from_client_input"));
        assert!(script.contains("type filter hook input priority filter; policy accept;"));
        // The host's own traffic comes first, also with the accept policy.
        let input = &script[script.find("chain input {").unwrap()..];
        assert!(
            input.find("iif lo accept").unwrap() < input.find("jump from_client_input").unwrap()
        );
        // With the accept policy, only clients' replies are accepted by state, before the client
        // chains: a connection a client opened itself still goes through them.
        assert!(!script.contains("    ct state established"));
        let input = &script[script.find("chain input {").unwrap()..];
        let reply = input
            .find("ct direction reply ct state established,related accept")
            .unwrap();
        assert!(reply < input.find("jump from_client_input").unwrap());
        assert!(script.contains("nd-neighbor-solicit"));
        // Router advertisements from clients are dropped before anything accepts ICMPv6.
        let chain = &script[script.find("chain from_client_input {").unwrap()..];
        let ra = chain
            .find("icmpv6 type { nd-router-advert, nd-redirect } drop")
            .unwrap();
        assert!(ra < chain.find("nd-neighbor-solicit").unwrap());
        assert!(ra < chain.find("ct state related").unwrap());
        let after = ra + chain[ra..].find('\n').unwrap();
        assert!(!chain[after..].contains("nd-router-advert"));
        assert!(script.contains("iifname @client_ifaces meta nfproto ipv6 drop"));
        assert!(routes(&s).is_empty());
    }

    #[test]
    fn tproxy_needs_routes() {
        let s = settings(
            r#"
[listen]
transparent = ["0.0.0.0:8000"]
interception = "tproxy"
"#,
        );
        let script = generate(&Input {
            settings: &s,
            sources: vec!["10.0.0.0/8".parse().unwrap()],
            interfaces: vec![],
            policy: Policy::Drop,
            allow_input: vec![22],
        })
        .unwrap();
        assert!(script.contains("tproxy ip to :8000 meta mark set 0x6b61 accept"));
        assert!(script.contains("type filter hook input priority filter; policy drop;"));
        assert!(script.contains("iif lo accept"));
        assert!(script.contains("tcp dport { 22 } accept"));
        // DNS managed elsewhere passes.
        assert!(script.contains("th dport 53 accept"));
        assert!(routes(&s).contains("ip route add local 0.0.0.0/0 dev lo table 27489"));
        let none = settings("[listen]\ninterception = \"none\"");
        assert!(
            generate(&Input {
                settings: &none,
                sources: vec![],
                interfaces: vec![],
                policy: Policy::Accept,
                allow_input: vec![],
            })
            .is_err()
        );
    }
}
