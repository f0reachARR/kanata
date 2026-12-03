//! Reading parts of a request: headers, credentials, body types, keys and JSON values.

use super::*;

/// The largest key value taken out of a request.
const KEY_MAX_CHARS: usize = 128;

pub(super) fn header<'h>(headers: &'h [(String, Vec<u8>)], name: &str) -> Option<&'h [u8]> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_slice())
}

pub(super) fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Basic credentials in a header value.
pub(super) fn basic_credentials(value: &[u8]) -> Option<(String, String)> {
    let value = std::str::from_utf8(value).ok()?;
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(BASE64.decode(encoded.trim()).ok()?).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

pub(super) fn is_json_type(content_type: Option<&[u8]>) -> bool {
    let Some(ct) = content_type.and_then(|v| std::str::from_utf8(v).ok()) else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    mime == "application/json" || mime.ends_with("+json")
}

pub(super) fn is_form_type(content_type: Option<&[u8]>) -> bool {
    content_type
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        })
        .is_some_and(|m| m == "application/x-www-form-urlencoded")
}

/// The decoded strings of a JSON or form body, joined (empty for other bodies).
pub(super) fn decoded_strings(body: &[u8], content_type: Option<&[u8]>) -> String {
    fn walk(value: &serde_json::Value, out: &mut String) {
        match value {
            serde_json::Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            serde_json::Value::Object(map) => map.iter().for_each(|(k, v)| {
                out.push_str(k);
                out.push('\n');
                walk(v, out);
            }),
            _ => {}
        }
    }
    let mut out = String::new();
    if is_json_type(content_type) {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
            walk(&value, &mut out);
        }
    } else if is_form_type(content_type)
        && let Ok(text) = std::str::from_utf8(body)
    {
        for (k, v) in path::form_pairs(text).unwrap_or_default() {
            out.push_str(&k);
            out.push('=');
            out.push_str(&v);
            out.push('\n');
        }
    }
    out
}

/// Takes a key out of the request: the first source that yields a value.
pub(super) fn extract_key(
    sources: &[KeySource],
    head: &Head<'_>,
    host: &str,
    query: Option<&[(String, String)]>,
    body: Body<'_>,
    encoded: bool,
) -> Result<String, &'static str> {
    let mut reason = "missing";
    for source in sources {
        let got: Result<String, &'static str> = match source {
            KeySource::Host => Ok(host.to_string()),
            KeySource::Query(name) => {
                let mut values = query
                    .unwrap_or_default()
                    .iter()
                    .filter(|(k, _)| k == name)
                    .map(|(_, v)| v);
                match values.next() {
                    None => Err("missing"),
                    Some(first) if values.all(|v| v == first) => Ok(first.clone()),
                    Some(_) => Err("duplicate-key"),
                }
            }
            KeySource::Header(name) => {
                let mut values = head.headers.iter().filter(|(n, _)| n == name);
                match (values.next(), values.next()) {
                    (Some((_, v)), None) => std::str::from_utf8(v)
                        .map(str::to_string)
                        .map_err(|_| "missing"),
                    (Some(_), Some(_)) => Err("duplicate-key"),
                    _ => Err("missing"),
                }
            }
            KeySource::BodyJson(name) => match body {
                Body::Empty | Body::Skipped => Err("no-body"),
                Body::TooLarge => Err("too-large"),
                Body::Complete(_) if encoded => Err("encoded"),
                Body::Complete(_) if !is_json_type(header(head.headers, "content-type")) => {
                    Err("not-json")
                }
                Body::Complete(bytes) => json_top_level(bytes, name).and_then(|v| match v {
                    serde_json::Value::String(s) => Ok(s),
                    serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => Ok(n.to_string()),
                    _ => Err("missing"),
                }),
            },
        };
        match got {
            Ok(v) if v.chars().count() <= KEY_MAX_CHARS => return Ok(v),
            Ok(_) => reason = "missing",
            Err(r) => reason = r,
        }
    }
    Err(reason)
}

/// The value of a top-level key of a JSON object. Duplicate keys (after unescaping) are an error,
/// because servers disagree on which one wins.
pub fn json_top_level(body: &[u8], key: &str) -> Result<serde_json::Value, &'static str> {
    let raw = json_top_level_raw(body, key)?;
    serde_json::from_str(raw.get()).map_err(|_| "invalid-json")
}

/// Like [`json_top_level`], but the value as it is written in `body` (a slice of it).
pub(super) fn json_top_level_raw<'b>(
    body: &'b [u8],
    key: &str,
) -> Result<&'b serde_json::value::RawValue, &'static str> {
    use serde::de::{Deserializer as _, IgnoredAny, MapAccess, Visitor};
    use serde_json::value::RawValue;

    struct Find<'k>(&'k str);

    impl<'de> Visitor<'de> for Find<'_> {
        type Value = Result<&'de RawValue, &'static str>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut found = None;
            let mut duplicate = false;
            while let Some(k) = map.next_key::<String>()? {
                if k == self.0 {
                    if found.is_some() {
                        duplicate = true;
                        map.next_value::<IgnoredAny>()?;
                    } else {
                        found = Some(map.next_value::<&'de RawValue>()?);
                    }
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(match (duplicate, found) {
                (true, _) => Err("duplicate-key"),
                (false, Some(v)) => Ok(v),
                (false, None) => Err("missing"),
            })
        }

        // Anything but an object at the top level.
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(Err("invalid-json"))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    let result = de.deserialize_any(Find(key)).map_err(|_| "invalid-json")?;
    de.end().map_err(|_| "invalid-json")?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_credentials_are_decoded() {
        // "user:pa:ss"
        assert_eq!(
            basic_credentials(b" basic dXNlcjpwYTpzcw== "),
            Some(("user".into(), "pa:ss".into()))
        );
        assert_eq!(basic_credentials(b"Bearer dXNlcjpwYXNz"), None);
        assert_eq!(basic_credentials(b"Basic !!!"), None);
        // "nocolon"
        assert_eq!(basic_credentials(b"Basic bm9jb2xvbg=="), None);
    }

    #[test]
    fn body_types() {
        assert!(is_json_type(Some(b"application/json; charset=utf-8")));
        assert!(is_json_type(Some(b"Application/Problem+JSON")));
        assert!(!is_json_type(Some(b"text/plain")));
        assert!(!is_json_type(None));
        assert!(is_form_type(Some(
            b"application/x-www-form-urlencoded;charset=UTF-8"
        )));
        assert!(!is_form_type(Some(b"multipart/form-data")));
    }

    #[test]
    fn decoded_strings_unescape_json_and_forms() {
        let json = decoded_strings(
            br#"{"a": ["x\u002dy", 1], "k\u0065y": "v"}"#,
            Some(b"application/json"),
        );
        assert_eq!(json, "a\nx-y\nkey\nv\n");
        let form = decoded_strings(b"a=x%2Dy&b=c+d", Some(b"application/x-www-form-urlencoded"));
        assert_eq!(form, "a=x-y\nb=c d\n");
        assert_eq!(decoded_strings(b"x%2Dy", Some(b"text/plain")), "");
    }

    #[test]
    fn contains_bytes_never_finds_nothing() {
        assert!(contains_bytes(b"abc", b"bc"));
        assert!(!contains_bytes(b"abc", b""));
        assert!(!contains_bytes(b"ab", b"abc"));
    }

    #[test]
    fn json_top_level_keys() {
        assert_eq!(
            json_top_level(br#"{"a": {"b": 1}, "app": "x"}"#, "app"),
            Ok("x".into())
        );
        assert_eq!(
            json_top_level(br#"{"app": 1, "app": 2}"#, "app"),
            Err("duplicate-key")
        );
        assert_eq!(json_top_level(br#"[1]"#, "app"), Err("invalid-json"));
        assert_eq!(json_top_level(br#"{"app": 1"#, "app"), Err("invalid-json"));
        assert_eq!(json_top_level(br#"{"other": 1}"#, "app"), Err("missing"));
        assert_eq!(
            json_top_level(br#"{"app": 1} x"#, "app"),
            Err("invalid-json")
        );
    }
}
