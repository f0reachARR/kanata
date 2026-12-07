//! Headers between the client and the upstream: what is forwarded, the Host sent, and real
//! values reflected back.

use http::{HeaderName, HeaderValue};
use kanata_policy::eval;

use crate::rewrite::{HOP_BY_HOP, connection_options};

/// Response headers in which a reflected real value is turned back into the placeholder.
const REFLECTING_HEADERS: &[&str] = &["location", "content-location", "link", "refresh"];

/// Drops the end-to-end headers the client's `Connection` header names, and those names from it,
/// so that a header a rule (or a broker) sets afterwards is not dropped as hop-by-hop on the way
/// out. Hop-by-hop names (`upgrade`, `te`, ...) stay: [`forwarded_headers`] decides on them.
pub(super) fn drop_connection_named(headers: &mut Vec<(String, Vec<u8>)>) {
    let named: Vec<String> = connection_options(
        headers
            .iter()
            .filter(|(n, _)| n == "connection")
            .map(|(_, v)| v.as_slice()),
    )
    .into_iter()
    .filter(|n| !HOP_BY_HOP.contains(&n.as_str()))
    .collect();
    if named.is_empty() {
        return;
    }
    headers.retain(|(n, _)| !named.contains(n));
    for (n, value) in headers.iter_mut() {
        if n == "connection" {
            let kept: Vec<&[u8]> = value
                .split(|b| *b == b',')
                .map(<[u8]>::trim_ascii)
                .filter(|t| {
                    !t.is_empty() && !named.iter().any(|n| n.as_bytes().eq_ignore_ascii_case(t))
                })
                .collect();
            *value = kept.join(&b", "[..]);
        }
    }
    headers.retain(|(n, v)| n != "connection" || !v.is_empty());
}

/// The client's headers that go upstream: not hop-by-hop ones (but `te: trailers`, and the
/// upgrade headers of an allowed upgrade), not `content-length` when the body changed, and not
/// `host`. Headers that are not valid HTTP are dropped.
pub(super) fn forwarded_headers(
    headers: &[(String, Vec<u8>)],
    upgrade: bool,
    body_changed: bool,
) -> Vec<(HeaderName, HeaderValue)> {
    let named = connection_options(
        headers
            .iter()
            .filter(|(n, _)| n == "connection")
            .map(|(_, v)| v.as_slice()),
    );
    let mut out = Vec::new();
    for (name, value) in headers {
        let lower = name.as_str();
        // `te: trailers` is end-to-end in practice (gRPC needs it); other `te` values are not.
        let te_trailers = lower == "te" && value.trim_ascii().eq_ignore_ascii_case(b"trailers");
        let kept_upgrade = upgrade && (lower == "upgrade" || lower == "connection");
        let hop_by_hop = HOP_BY_HOP.contains(&lower) || named.iter().any(|n| n == lower);
        if hop_by_hop && !te_trailers && !kept_upgrade {
            continue;
        }
        if lower == "content-length" && body_changed {
            continue;
        }
        // The Host sent upstream is always the name that was decided on (an absolute-form request
        // line could otherwise name one host while Host routes to another behind the same CDN).
        if lower == "host" {
            continue;
        }
        // Only kanata states who sent a request.
        if lower == crate::assertion::HEADER {
            continue;
        }
        let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value),
        ) else {
            continue;
        };
        out.push((n, v));
    }
    out
}

/// The Host sent upstream: the name the rules decided on, with the port the connection goes to
/// unless it is the default for the scheme.
pub(super) fn upstream_host(host: &str, port: u16, tls: bool) -> String {
    let name = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == if tls { 443 } else { 80 } {
        name
    } else {
        format!("{name}:{port}")
    }
}

/// Real values reflected in response headers go back to placeholders.
pub(super) fn scrub_reflected_headers(
    headers: &mut http::HeaderMap,
    reflections: &[eval::Reflection],
) {
    if reflections.is_empty() {
        return;
    }
    for name in REFLECTING_HEADERS {
        let values: Vec<HeaderValue> = headers.get_all(*name).iter().cloned().collect();
        if values.is_empty() {
            continue;
        }
        let replaced: Vec<HeaderValue> = values
            .iter()
            .map(|v| {
                eval::scrub_reflection(v.as_bytes(), reflections)
                    .and_then(|b| HeaderValue::from_bytes(&b).ok())
                    .unwrap_or_else(|| v.clone())
            })
            .collect();
        headers.remove(*name);
        for v in replaced {
            headers.append(*name, v);
        }
    }
}

/// Whether the `upgrade` header asks for WebSocket (and nothing else).
pub(super) fn is_websocket(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(http::header::UPGRADE).iter();
    match (values.next(), values.next()) {
        (Some(v), None) => v
            .to_str()
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("websocket")),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &str, value: &str) -> (String, Vec<u8>) {
        (name.to_string(), value.as_bytes().to_vec())
    }

    fn names(headers: &[(String, Vec<u8>)], upgrade: bool, body_changed: bool) -> Vec<String> {
        forwarded_headers(headers, upgrade, body_changed)
            .into_iter()
            .map(|(n, _)| n.as_str().to_string())
            .collect()
    }

    #[test]
    fn forwards_end_to_end_headers_only() {
        let headers = [
            h("accept", "*/*"),
            h("connection", "keep-alive"),
            h("proxy-authorization", "Basic eDp5"),
            h("host", "other.example"),
            h("content-length", "3"),
            h("bad header", "x"),
        ];
        assert_eq!(names(&headers, false, false), ["accept", "content-length"]);
        // The length of a changed body is kanata's.
        assert_eq!(names(&headers, false, true), ["accept"]);
    }

    #[test]
    fn te_trailers_and_allowed_upgrades_pass() {
        let headers = [
            h("te", " Trailers "),
            h("upgrade", "websocket"),
            h("connection", "Upgrade"),
        ];
        assert_eq!(names(&headers, false, false), ["te"]);
        assert_eq!(
            names(&headers, true, false),
            ["te", "upgrade", "connection"]
        );
        assert!(names(&[h("te", "gzip")], false, false).is_empty());
    }

    #[test]
    fn headers_named_by_connection_are_hop_by_hop() {
        let headers = [
            h("connection", "close, X-Internal-Auth"),
            h("connection", "te,host , content-length"),
            h("x-internal-auth", "admin"),
            h("te", "trailers"),
            h("accept", "*/*"),
            h("content-length", "3"),
        ];
        assert_eq!(
            names(&headers, false, false),
            ["te", "accept", "content-length"]
        );
    }

    #[test]
    fn upstream_host_has_the_port_unless_default() {
        assert_eq!(upstream_host("a.example", 443, true), "a.example");
        assert_eq!(upstream_host("a.example", 80, false), "a.example");
        assert_eq!(upstream_host("a.example", 80, true), "a.example:80");
        assert_eq!(upstream_host("a.example", 8443, true), "a.example:8443");
        assert_eq!(upstream_host("2001:db8::1", 443, true), "[2001:db8::1]");
        assert_eq!(
            upstream_host("[2001:db8::1]", 8080, false),
            "[2001:db8::1]:8080"
        );
    }

    #[test]
    fn reflected_values_go_back_to_placeholders() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "location",
            HeaderValue::from_static("https://a.example/?k=real-secret"),
        );
        headers.append("link", HeaderValue::from_static("<https://a.example/>"));
        headers.append(
            "link",
            HeaderValue::from_static("<https://a.example/real-secret>"),
        );
        headers.insert("x-other", HeaderValue::from_static("real-secret"));
        let reflections = [eval::Reflection {
            real: b"real-secret".to_vec().into(),
            placeholder: "ph-123".into(),
        }];
        scrub_reflected_headers(&mut headers, &reflections);
        assert_eq!(headers["location"], "https://a.example/?k=ph-123");
        let links: Vec<_> = headers.get_all("link").iter().collect();
        assert_eq!(
            links,
            ["<https://a.example/>", "<https://a.example/ph-123>"]
        );
        // Only headers known to reflect URLs are looked at.
        assert_eq!(headers["x-other"], "real-secret");
    }

    #[test]
    fn websocket_upgrades_only() {
        let upgrade = |values: &[&'static str]| {
            let mut headers = http::HeaderMap::new();
            for v in values {
                headers.append("upgrade", HeaderValue::from_static(v));
            }
            is_websocket(&headers)
        };
        assert!(upgrade(&["WebSocket"]));
        assert!(!upgrade(&[]));
        assert!(!upgrade(&["h2c"]));
        assert!(!upgrade(&["websocket", "h2c"]));
    }
}
