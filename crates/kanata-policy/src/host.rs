//! Host name patterns.
//!
//! A pattern is either an exact name (`example.com`) or a wildcard (`*.example.com`). A wildcard
//! matches every subdomain at any depth and never the apex itself; the same meaning is used by
//! the HTTP decision and by the built-in DNS.

/// Lower-cases a host name and strips a port and a trailing dot.
pub fn normalize_host(host: &str) -> String {
    let host = match host.rsplit_once(':') {
        // An IPv6 address cannot be told apart from a port unless it is bracketed.
        Some((name, port))
            if port.chars().all(|c| c.is_ascii_digit())
                && (!name.contains(':') || name.ends_with(']')) =>
        {
            name
        }
        _ => host,
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether `host` (already normalized) matches `pattern`.
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}")),
        None => host == pattern,
    }
}

/// Whether `host` matches any of `patterns`. `host` is normalized first.
pub fn host_matches<S: AsRef<str>>(host: &str, patterns: &[S]) -> bool {
    let host = normalize_host(host);
    patterns
        .iter()
        .any(|pattern| host_matches_pattern(&host, pattern.as_ref()))
}

/// Whether some host matches both patterns.
pub fn hosts_overlap(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    a == b || host_matches_pattern(&a, &b) || host_matches_pattern(&b, &a) || {
        // Two wildcards overlap when one suffix is under the other.
        match (a.strip_prefix("*."), b.strip_prefix("*.")) {
            (Some(x), Some(y)) => {
                x == y || x.ends_with(&format!(".{y}")) || y.ends_with(&format!(".{x}"))
            }
            _ => false,
        }
    }
}

/// Whether every host matched by `inner` is also matched by `outer`.
pub fn host_pattern_covers(outer: &str, inner: &str) -> bool {
    let (outer, inner) = (outer.to_ascii_lowercase(), inner.to_ascii_lowercase());
    if outer == inner {
        return true;
    }
    match (outer.strip_prefix("*."), inner.strip_prefix("*.")) {
        (Some(_), None) => host_matches_pattern(&inner, &outer),
        (Some(o), Some(i)) => i.ends_with(&format!(".{o}")),
        _ => false,
    }
}

/// Whether some host matches a pattern of each list.
pub fn lists_overlap(a: &[String], b: &[String]) -> bool {
    a.iter().any(|x| b.iter().any(|y| hosts_overlap(x, y)))
}

/// Whether every host matched by a pattern of `inner` is matched by a pattern of `outer`.
pub fn list_covers(outer: &[String], inner: &[String]) -> bool {
    inner
        .iter()
        .all(|i| outer.iter().any(|o| host_pattern_covers(o, i)))
}

/// Whether `pattern` is a valid host pattern: an exact name, an IP address, or `*.` followed by a
/// name. Wildcards in other positions are not allowed.
pub fn valid_host_pattern(pattern: &str) -> bool {
    let name = pattern.strip_prefix("*.").unwrap_or(pattern);
    if name.parse::<std::net::IpAddr>().is_ok() && !pattern.starts_with("*.") {
        return true;
    }
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        assert_eq!(normalize_host("Example.COM.:443"), "example.com");
        assert_eq!(normalize_host("[::1]:80"), "[::1]");
        assert_eq!(normalize_host("::1"), "::1");
    }

    #[test]
    fn matches_patterns() {
        let patterns = ["example.com", "*.docker.com"];
        assert!(host_matches("Example.COM.", &patterns));
        assert!(host_matches("example.com:443", &patterns));
        assert!(host_matches("production.cloudfront.docker.com", &patterns));
        assert!(!host_matches("docker.com", &patterns));
        assert!(!host_matches("evil-docker.com", &patterns));
        assert!(!host_matches("example.com.evil.net", &patterns));
    }

    #[test]
    fn overlaps_and_covers() {
        assert!(hosts_overlap("*.a.com", "x.a.com"));
        assert!(hosts_overlap("*.a.com", "*.b.a.com"));
        assert!(!hosts_overlap("*.a.com", "a.com"));
        assert!(!hosts_overlap("*.a.com", "*.b.com"));
        assert!(host_pattern_covers("*.a.com", "x.a.com"));
        assert!(host_pattern_covers("*.a.com", "*.b.a.com"));
        assert!(!host_pattern_covers("*.b.a.com", "*.a.com"));
        assert!(!host_pattern_covers("x.a.com", "*.a.com"));
    }

    #[test]
    fn validates_patterns() {
        assert!(valid_host_pattern("api.github.com"));
        assert!(valid_host_pattern("*.cybozu.com"));
        assert!(valid_host_pattern("10.0.0.1"));
        assert!(!valid_host_pattern("a.*.com"));
        assert!(!valid_host_pattern("*"));
        assert!(!valid_host_pattern(""));
        assert!(!valid_host_pattern("a..com"));
    }
}
