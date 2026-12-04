//! Path globs and query parsing.
//!
//! A path glob is split into segments. `*` matches any string without `/` within a segment, and a
//! segment that is exactly `**` matches zero or more segments. Before matching, the request path is
//! normalized (percent-decoding and collapsing `//`) and lower-cased, so matching is
//! case-insensitive. The query is not part of the path.
//!
//! The path is forwarded as the client sent it, and servers disagree on what a path means: some
//! resolve `.` and `..` and some do not, some decode `%2F` into a separator, some drop `;params`
//! from segments, some treat `\` as `/`. A rule must hold whichever way the upstream reads the path,
//! so paths with `.` or `..` segments, `\`, `;` or control characters (raw or percent-encoded) are
//! refused as `bad-path`. A path with an encoded `/` has two readings ([`readings`]): `%2F` kept
//! inside its segment (as `%2f`), and `%2F` as a separator. Rules are applied to both, and the
//! stricter outcome wins.

/// The readings of a path (which may include a query), as lower-cased segments: one, or two when
/// it contains an encoded `/` (first with `%2F` kept inside the segment as `%2f`, then with it as a
/// separator). Returns `None` when percent-encoding is broken or the path is ambiguous in either
/// reading (`.` or `..` segments, `\`, `;` or control characters).
pub fn readings(path_and_query: &str) -> Option<Vec<Vec<String>>> {
    let path = path_and_query.split(['?', '#']).next().unwrap_or_default();
    let mut kept: Vec<String> = Vec::new();
    let mut split: Vec<String> = Vec::new();
    let mut encoded_slash = false;
    for raw in path.split('/') {
        // The parts between encoded slashes.
        let mut parts = Vec::new();
        let mut rest = raw;
        while let Some(at) = rest.to_ascii_lowercase().find("%2f") {
            parts.push(&rest[..at]);
            rest = &rest[at + 3..];
            encoded_slash = true;
        }
        parts.push(rest);
        let mut decoded = Vec::with_capacity(parts.len());
        for part in parts {
            let d = percent_decode(part)?.to_ascii_lowercase();
            if d.contains(['\\', ';', '/']) || d.chars().any(char::is_control) {
                return None;
            }
            decoded.push(d);
        }
        let whole = decoded.join("%2f");
        if whole == "." || whole == ".." {
            return None;
        }
        if !whole.is_empty() {
            kept.push(whole);
        }
        for d in decoded {
            match d.as_str() {
                "" => {}
                "." | ".." => return None,
                _ => split.push(d),
            }
        }
    }
    Some(if encoded_slash {
        vec![kept, split]
    } else {
        vec![kept]
    })
}

/// A lenient reading of a path, for paths that rewrite rules must not miss: fully
/// percent-decoded (`%2F` as a separator), cut at a decoded `?` or `#`, with trailing dots and
/// white space trimmed from segments, lower-cased. Servers that read a path this loosely exist;
/// a client has no reason to spell an owned path this way.
pub fn loose_reading(path_and_query: &str) -> Vec<String> {
    let path = path_and_query.split(['?', '#']).next().unwrap_or_default();
    let Some(decoded) = percent_decode(path) else {
        return Vec::new();
    };
    let decoded = decoded.split(['?', '#']).next().unwrap_or_default();
    decoded
        .split('/')
        .map(|s| {
            s.trim_end_matches(|c: char| c == '.' || c.is_whitespace())
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// The path as segments with `%2F` as a separator (the last of [`readings`]).
pub fn normalize(path_and_query: &str) -> Option<Vec<String>> {
    readings(path_and_query)?.pop()
}

/// Splits a path glob into lower-cased segments.
pub fn pattern(glob: &str) -> Vec<String> {
    glob.to_ascii_lowercase()
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether a normalized path matches any of the patterns. No patterns match every path.
pub fn matches_any(patterns: &[Vec<String>], path: &[String]) -> bool {
    patterns.is_empty() || patterns.iter().any(|p| glob(p, path))
}

/// Whether some path may match both patterns. Errs towards `true`: it is `false` only when a
/// literal segment differs, or the lengths differ without `**`.
pub fn patterns_may_intersect(a: &[String], b: &[String]) -> bool {
    match (a.split_first(), b.split_first()) {
        (None, None) => true,
        (Some((x, _)), _) if x == "**" => true,
        (_, Some((y, _))) if y == "**" => true,
        (None, Some(_)) | (Some(_), None) => false,
        (Some((x, xs)), Some((y, ys))) => {
            let literal = |s: &str| !s.contains('*');
            (!literal(x) || !literal(y) || x == y) && patterns_may_intersect(xs, ys)
        }
    }
}

/// Whether some path may match a pattern of both sets (no patterns: every path).
pub fn pattern_sets_may_intersect(a: &[Vec<String>], b: &[Vec<String>]) -> bool {
    a.is_empty()
        || b.is_empty()
        || a.iter()
            .any(|x| b.iter().any(|y| patterns_may_intersect(x, y)))
}

/// Whether `path` matches the segment pattern. Linear in the pattern times the path, however
/// many `**` the pattern has (trying every split per `**` is exponential in their number).
pub fn glob(pattern: &[String], path: &[String]) -> bool {
    // `reach[i]`: the pattern so far matches the first `i` segments of the path.
    let mut reach = vec![false; path.len() + 1];
    reach[0] = true;
    for p in pattern {
        if p == "**" {
            // Any number of segments: every position from the first reached one.
            if let Some(first) = reach.iter().position(|r| *r) {
                reach[first..].fill(true);
            }
        } else {
            for i in (0..path.len()).rev() {
                reach[i + 1] = reach[i] && segment_matches(p, &path[i]);
            }
            reach[0] = false;
        }
        if !reach.contains(&true) {
            return false;
        }
    }
    reach[path.len()]
}

/// Matches one segment (or a query value) against a pattern where `*` is any string.
pub fn segment_matches(pattern: &str, segment: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == segment;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if segment.len() < first.len() + last.len()
        || !segment.starts_with(first)
        || !segment.ends_with(last)
    {
        return false;
    }
    let mut rest = &segment[first.len()..segment.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    true
}

/// Whether every path matched by `inner` is matched by `outer` (conservative: may answer `false`
/// for patterns that do cover each other).
pub fn pattern_covers(outer: &[String], inner: &[String]) -> bool {
    match (outer.split_first(), inner.split_first()) {
        (None, None) => true,
        (Some((o, orest)), _) if o == "**" => {
            // `**` covers any run of inner segments, including other `**`.
            (0..=inner.len()).any(|skip| pattern_covers(orest, &inner[skip..]))
        }
        (Some((o, orest)), Some((i, irest))) => {
            i != "**"
                && (o == i
                    || (o.contains('*') && !i.contains('*') && segment_matches(o, i))
                    || o == "*")
                && pattern_covers(orest, irest)
        }
        _ => false,
    }
}

/// Whether the patterns in `outer` cover every pattern in `inner`. Empty means "every path".
pub fn patterns_cover(outer: &[Vec<String>], inner: &[Vec<String>]) -> bool {
    if outer.is_empty() {
        return true;
    }
    if inner.is_empty() {
        return outer.iter().any(|o| o.len() == 1 && o[0] == "**");
    }
    inner
        .iter()
        .all(|i| outer.iter().any(|o| pattern_covers(o, i)))
}

/// Parses the query into decoded key/value pairs (`+` is a space). Returns `None` when something
/// cannot be decoded.
pub fn query_pairs(path_and_query: &str) -> Option<Vec<(String, String)>> {
    let Some((_, query)) = path_and_query.split_once('?') else {
        return Some(vec![]);
    };
    form_pairs(query.split('#').next().unwrap_or_default())
}

/// The decoded pairs of a form body (`application/x-www-form-urlencoded`), or of a query without
/// its `?` and fragment. In a form, `#` is data like any other character. `None` when
/// percent-encoding is broken.
pub fn form_pairs(text: &str) -> Option<Vec<(String, String)>> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((decode_component(key)?, decode_component(value)?))
        })
        .collect()
}

/// The keys of the query (for logs; values are never logged).
pub fn query_keys(path_and_query: &str) -> Vec<String> {
    // Each key once, in the order of first appearance.
    let mut seen = std::collections::HashSet::new();
    query_pairs(path_and_query)
        .unwrap_or_default()
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| seen.insert(k.clone()))
        .collect()
}

/// Whether the query satisfies every condition (key → value glob). A key that appears several
/// times must match with every value, because servers disagree on which one they use.
pub fn query_matches<K: AsRef<str>, V: AsRef<str>>(
    conditions: &[(K, V)],
    pairs: &[(String, String)],
) -> bool {
    conditions.iter().all(|(key, pattern)| {
        let mut values = pairs.iter().filter(|(k, _)| k == key.as_ref()).peekable();
        values.peek().is_some() && values.all(|(_, value)| segment_matches(pattern.as_ref(), value))
    })
}

/// Decodes a query key or value; `+` becomes a space.
pub fn decode_component(text: &str) -> Option<String> {
    decode(text, true)
}

/// Percent-encodes a query component (everything but unreserved characters).
pub fn encode_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Decodes percent-encoding.
fn percent_decode(segment: &str) -> Option<String> {
    decode(segment, false)
}

/// Decodes `%XX` (two hex digits, nothing else), and `+` as a space when `plus_as_space`. `None`
/// for a malformed escape or a result that is not UTF-8.
fn decode(text: &str, plus_as_space: bool) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out = Vec::with_capacity(text.len());
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'%' => {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                (digit()? * 16 + digit()?) as u8
            }
            b'+' if plus_as_space => b' ',
            byte => byte,
        });
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(p: &str) -> Vec<String> {
        normalize(p).unwrap()
    }

    fn matches(p: &str, request: &str) -> bool {
        glob(&pattern(p), &path(request))
    }

    #[test]
    fn lists_each_query_key_once() {
        assert_eq!(query_keys("/p?a=1&b=2&a=3&c&b"), ["a", "b", "c"]);
        assert!(query_keys("/p").is_empty());
    }

    #[test]
    fn normalizes_paths() {
        assert_eq!(path("/repos//a/b/c?x=1"), ["repos", "a", "b", "c"]);
        assert_eq!(path("/Repos/Forte%46ibre"), ["repos", "fortefibre"]);
        assert_eq!(path("/a/.b/..c/b.."), ["a", ".b", "..c", "b.."]);
        // Ambiguous paths are refused: the upstream may read them differently from the rules.
        for p in [
            "/a/./b",
            "/a/../b",
            "/a/..",
            "/a/.",
            "/a/%2e%2E/b",
            "/a/.%2e/b",
            "/x/..%2fadmin/y",
            "/x/a%2f..%2fadmin",
            "/x/..;/admin",
            "/admin;a=b/x",
            "/x\\..\\admin",
            "/a%5Cb",
            "/a%3Bb",
            "/a%00b",
            "/a%0ab",
        ] {
            assert!(normalize(p).is_none(), "{p}");
        }
        assert!(normalize("/../etc").is_none());
        // An encoded slash gives two readings.
        assert_eq!(readings("/a/b").unwrap(), [["a", "b"]]);
        assert_eq!(
            readings("/@Scope%2Fname/x").unwrap(),
            [vec!["@scope%2fname", "x"], vec!["@scope", "name", "x"]]
        );
        assert_eq!(
            readings("/a%2F%2Fb").unwrap(),
            [vec!["a%2f%2fb"], vec!["a", "b"]]
        );
        assert!(normalize("/%zz").is_none());
    }

    #[test]
    fn glob_matching() {
        assert!(matches("/repos/*/*", "/repos/a/b"));
        assert!(!matches("/repos/*/*", "/repos/a/b/c"));
        assert!(matches("/repos/Org/**", "/repos/org/repo/pulls/1"));
        assert!(matches("/repos/Org/**", "/repos/Org"));
        assert!(!matches("/repos/Org/**", "/repos/other/repo"));
        assert!(matches(
            "/*/*.git/git-receive-pack",
            "/o/r.git/git-receive-pack"
        ));
        assert!(!matches(
            "/*/*.git/git-receive-pack",
            "/o/r/git-receive-pack"
        ));
        assert!(matches("/**/info/refs", "/a/b.git/info/refs?service=x"));
        assert!(matches("/a*b*c", "/aXXbYYc"));
        assert!(!matches("/a*b*c", "/aXXcYYb"));
        assert!(!matches("/ab*ba", "/aba"));
        assert!(matches("/", "/"));
        assert!(matches("/**", "/anything/at/all"));
    }

    /// The same answers as trying every split, on every small pattern and path.
    #[test]
    fn glob_agrees_with_backtracking() {
        fn backtrack(pattern: &[String], path: &[String]) -> bool {
            match pattern.split_first() {
                None => path.is_empty(),
                Some((first, rest)) if first == "**" => {
                    (0..=path.len()).any(|skip| backtrack(rest, &path[skip..]))
                }
                Some((first, rest)) => path.split_first().is_some_and(|(segment, path_rest)| {
                    segment_matches(first, segment) && backtrack(rest, path_rest)
                }),
            }
        }
        // Every sequence of up to `len` items from `alphabet`.
        fn all(alphabet: &[&str], len: usize) -> Vec<Vec<String>> {
            let mut out = vec![vec![]];
            let mut last = vec![vec![]];
            for _ in 0..len {
                last = last
                    .iter()
                    .flat_map(|s: &Vec<String>| {
                        alphabet.iter().map(move |a| {
                            let mut s = s.clone();
                            s.push(a.to_string());
                            s
                        })
                    })
                    .collect();
                out.extend(last.iter().cloned());
            }
            out
        }
        for pattern in all(&["**", "*", "a", "b*"], 4) {
            for path in all(&["a", "b", "bc"], 4) {
                assert_eq!(
                    glob(&pattern, &path),
                    backtrack(&pattern, &path),
                    "{pattern:?} {path:?}"
                );
            }
        }
    }

    /// Many `**` against a long path that does not match.
    #[test]
    fn glob_is_not_exponential_in_double_stars() {
        let pattern = pattern(&"/**/a".repeat(16));
        let path: Vec<String> = std::iter::repeat_n("a".to_string(), 800)
            .chain(["b".to_string()])
            .collect();
        let started = std::time::Instant::now();
        assert!(!glob(&pattern, &path));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn coverage() {
        let c = |o: &str, i: &str| pattern_covers(&pattern(o), &pattern(i));
        assert!(c("/**", "/a/b"));
        assert!(c("/a/**", "/a/b/**"));
        assert!(c("/a/*", "/a/b"));
        assert!(c("/a/*", "/a/b*"));
        assert!(!c("/a/b", "/a/*"));
        assert!(!c("/a/b/**", "/a/**"));
        assert!(c("/k/v1/**", "/k/v1/records.json"));
        assert!(patterns_cover(&[], &[pattern("/a")]));
        assert!(!patterns_cover(&[pattern("/a")], &[]));
        assert!(patterns_cover(&[pattern("/**")], &[]));
    }

    #[test]
    fn parses_queries() {
        let pairs = |p: &str| query_pairs(p).unwrap();
        assert!(pairs("/a").is_empty());
        assert_eq!(
            pairs("/a?x=1&&y&z=a%20b+c&%41=%3D#frag"),
            vec![
                ("x".to_string(), "1".to_string()),
                ("y".into(), "".into()),
                ("z".into(), "a b c".into()),
                ("A".into(), "=".into())
            ]
        );
        assert!(query_pairs("/a?x=%zz").is_none());
        assert!(query_pairs("/a?x=%ff").is_none());
    }

    #[test]
    fn query_conditions() {
        let cond = [("service", "git-upload-pack"), ("v", "2*")];
        let ok = |q: &str| query_matches(&cond, &query_pairs(q).unwrap());
        assert!(ok("/?v=2.1&service=git-upload-pack"));
        assert!(ok("/?service=git%2Dupload%2Dpack&v=2"));
        assert!(!ok("/?service=git-upload-pack"));
        assert!(!ok("/?service=Git-Upload-Pack&v=2"));
        assert!(!ok(
            "/?service=git-upload-pack&service=git-receive-pack&v=2"
        ));
    }

    #[test]
    fn encodes_components() {
        assert_eq!(encode_component("a b/c"), "a%20b%2Fc");
        assert_eq!(
            decode_component(&encode_component("x+y=z&")).unwrap(),
            "x+y=z&"
        );
    }

    #[test]
    fn decodes_only_two_hex_digits() {
        assert_eq!(decode_component("a%2Fb+c").unwrap(), "a/b c");
        assert_eq!(percent_decode("a+b%41").unwrap(), "a+bA");
        // A sign is not a digit, though `from_str_radix` accepts one.
        for text in ["%+a", "%-1", "%zz", "%4", "%"] {
            assert_eq!(decode_component(text), None, "{text}");
            assert_eq!(percent_decode(text), None, "{text}");
        }
    }

    #[test]
    fn patterns_that_may_intersect() {
        let may = |a: &str, b: &str| patterns_may_intersect(&pattern(a), &pattern(b));
        assert!(may("/v1/oauth/token", "/v1/oauth/token"));
        assert!(!may("/v1/oauth/token", "/v1/oauth/revoke"));
        assert!(!may("/v1/oauth/token", "/v1/oauth"));
        assert!(may("/v1/*/token", "/v1/oauth/token"));
        assert!(may("/v1/**", "/v1/oauth/token"));
        assert!(may("/**", "/anything"));
        assert!(!may("/api/**", "/oauth/token"));
        assert!(pattern_sets_may_intersect(&[], &[pattern("/x")]));
    }
}
