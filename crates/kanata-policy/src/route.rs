//! Routes: sending the requests of an allow rule to another URL.

use serde::Serialize;

use crate::config::Route;
use crate::host::valid_host_pattern;

/// A route as evaluated. The target is fixed by the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompiledRoute {
    /// As written.
    pub to: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
    /// Requests carry a signed assertion.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub assertion: bool,
    /// `https://` (TLS to the target) or `http://`.
    #[serde(skip)]
    pub tls: bool,
    /// The target's name, lower case: a DNS name or an IPv4 address.
    #[serde(skip)]
    pub host: String,
    #[serde(skip)]
    pub port: u16,
    /// Prepended to the request's path: empty or `/segments` without a trailing `/`.
    #[serde(skip)]
    pub prefix: String,
}

impl CompiledRoute {
    /// Parses a route's target. The error says what is wrong with it.
    pub fn parse(route: &Route) -> Result<Self, String> {
        let to = route.to.as_str();
        let (tls, rest) = if let Some(rest) = to.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = to.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err("must start with https:// or http://".into());
        };
        if rest.contains(['?', '#']) {
            return Err("must not have a query or a fragment".into());
        }
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err("must not have user information".into());
        }
        if authority.starts_with('[') {
            return Err("IPv6 addresses are not supported as targets".into());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                let port = port
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or("has an invalid port")?;
                (host, port)
            }
            None => (authority, if tls { 443 } else { 80 }),
        };
        if host.starts_with("*.") || !valid_host_pattern(host) {
            return Err(format!("{host:?} is not a valid host name"));
        }
        let prefix = path.strip_suffix('/').unwrap_or(path);
        if !valid_prefix(prefix) {
            return Err(
                "the path must be segments of letters, digits, -, _, . or ~, without . or .. \
                 segments"
                    .into(),
            );
        }
        if route.assertion && !tls {
            return Err(
                "must be https:// to carry assertions (they would be readable on the way)".into(),
            );
        }
        Ok(Self {
            to: route.to.clone(),
            allow_private: route.allow_private,
            assertion: route.assertion,
            tls,
            host: host.to_ascii_lowercase(),
            port,
            prefix: prefix.to_string(),
        })
    }

    /// The path and query sent to the target for a request's path and query (origin form).
    pub fn path_and_query(&self, original: &str) -> String {
        format!("{}{original}", self.prefix)
    }

    /// The `host` header sent to the target.
    pub fn authority(&self) -> String {
        if self.port == if self.tls { 443 } else { 80 } {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A path prefix without characters that servers may read differently.
fn valid_prefix(prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let Some(rest) = prefix.strip_prefix('/') else {
        return false;
    };
    rest.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(to: &str) -> Result<CompiledRoute, String> {
        CompiledRoute::parse(&Route {
            to: to.into(),
            allow_private: false,
            assertion: false,
        })
    }

    #[test]
    fn parses_targets() {
        let r = parse("https://Cache.Internal/registry/").unwrap();
        assert!(r.tls);
        assert_eq!(
            (r.host.as_str(), r.port, r.prefix.as_str()),
            ("cache.internal", 443, "/registry")
        );
        assert_eq!(r.path_and_query("/a?b=1"), "/registry/a?b=1");
        assert_eq!(r.authority(), "cache.internal");

        let r = parse("http://10.0.0.5:8080").unwrap();
        assert!(!r.tls);
        assert_eq!(
            (r.host.as_str(), r.port, r.prefix.as_str()),
            ("10.0.0.5", 8080, "")
        );
        assert_eq!(r.path_and_query("/x"), "/x");
        assert_eq!(r.authority(), "10.0.0.5:8080");
    }

    #[test]
    fn assertions_need_tls() {
        let route = |to: &str| Route {
            to: to.into(),
            allow_private: false,
            assertion: true,
        };
        assert!(CompiledRoute::parse(&route("https://cache.internal")).is_ok());
        assert!(CompiledRoute::parse(&route("http://cache.internal")).is_err());
    }

    #[test]
    fn refuses_bad_targets() {
        for to in [
            "cache.internal",
            "ftp://cache.internal",
            "https://",
            "https://*.cache.internal",
            "https://user@cache.internal",
            "https://cache.internal:0",
            "https://cache.internal:99999",
            "https://cache.internal/a?b",
            "https://cache.internal/a#b",
            "https://[::1]/",
            "https://cache.internal/a/../b",
            "https://cache.internal/a//b",
            "https://cache.internal/a%2Fb",
            "https://cache.internal/a;b",
        ] {
            assert!(parse(to).is_err(), "{to}");
        }
    }
}
