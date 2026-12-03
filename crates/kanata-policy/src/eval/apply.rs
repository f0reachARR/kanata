//! Step 4: writing the real values the caller fetched for a plan, and scrubbing them from what
//! comes back.

use super::*;

/// The parts of a request that [`apply`] rewrites.
pub struct Parts<'a> {
    pub headers: &'a mut Vec<(String, Vec<u8>)>,
    pub path_and_query: &'a mut String,
    /// The body, when it was read completely.
    pub body: Option<&'a mut Vec<u8>>,
}

/// A real value that was written, with its placeholder, to undo reflections in the response.
pub struct Reflection {
    pub real: Vec<u8>,
    pub placeholder: String,
}

impl Drop for Reflection {
    fn drop(&mut self) {
        self.real.iter_mut().for_each(|b| *b = 0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyError {
    /// The value cannot be put in a header (control characters).
    InvalidValue(String),
}

/// Writes real values. `values[i]` is the value for `plan.items[i]`; `None` means the source has no
/// value, and the placeholder is sent unchanged.
pub fn apply(
    effective: &Effective,
    plan: &Plan,
    parts: Parts<'_>,
    values: &[Option<&[u8]>],
) -> Result<Vec<Reflection>, ApplyError> {
    let Parts {
        headers,
        path_and_query,
        mut body,
    } = parts;
    let mut reflections = Vec::new();
    // Headers set regardless of the client are written last: they remove and append headers,
    // which would shift the positions the other items point at.
    let mut order: Vec<usize> = (0..plan.items.len().min(values.len())).collect();
    order.sort_by_key(|&i| matches!(plan.items[i].target, Target::SetHeader { .. }));
    for i in order {
        let (item, value) = (&plan.items[i], &values[i]);
        let Some(value) = value else { continue };
        let inject = effective.inject(item);
        let header_safe = !value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0));
        match &item.target {
            Target::Header { index } => {
                if !header_safe {
                    return Err(ApplyError::InvalidValue(item.secret.clone()));
                }
                let current = &headers[*index].1;
                let new = match inject.format {
                    InjectFormat::Replace => {
                        replace_bytes(current, item.placeholder.as_bytes(), value)
                    }
                    InjectFormat::BasicPassword => {
                        let Some((user, _)) = basic_credentials(current) else {
                            continue;
                        };
                        let user = inject.username.clone().unwrap_or(user);
                        let mut raw = format!("{user}:").into_bytes();
                        raw.extend_from_slice(value);
                        let encoded = format!("Basic {}", BASE64.encode(&raw));
                        raw.iter_mut().for_each(|b| *b = 0);
                        encoded.into_bytes()
                    }
                };
                headers[*index].1 = new;
            }
            Target::SetHeader { name } => {
                if !header_safe {
                    return Err(ApplyError::InvalidValue(item.secret.clone()));
                }
                headers.retain(|(n, _)| n != name);
                let new = match inject.format {
                    InjectFormat::Replace => value.to_vec(),
                    InjectFormat::BasicPassword => {
                        let mut raw = format!("{}:", inject.username.clone().unwrap_or_default())
                            .into_bytes();
                        raw.extend_from_slice(value);
                        format!("Basic {}", BASE64.encode(&raw)).into_bytes()
                    }
                };
                headers.push((name.clone(), new));
            }
            Target::Query { param } => {
                let real = std::str::from_utf8(value)
                    .map_err(|_| ApplyError::InvalidValue(item.secret.clone()))?;
                *path_and_query = rewrite_query(path_and_query, param, &item.placeholder, real);
            }
            Target::BodyForm { param } => {
                let real = std::str::from_utf8(value)
                    .map_err(|_| ApplyError::InvalidValue(item.secret.clone()))?;
                if let Some(body) = body.as_deref_mut() {
                    let text = String::from_utf8_lossy(body).into_owned();
                    *body = rewrite_pairs(&text, param, &item.placeholder, real).into_bytes();
                }
            }
            Target::BodyJson { param } => {
                let real = std::str::from_utf8(value)
                    .map_err(|_| ApplyError::InvalidValue(item.secret.clone()))?;
                // Only the value's own bytes are replaced: the rest of the body is sent as written
                // (re-serializing would change numbers, escapes and duplicate keys).
                if let Some(body) = body.as_deref_mut()
                    && let Ok(raw) = json_top_level_raw(body, param)
                    && let Ok(serde_json::Value::String(s)) =
                        serde_json::from_str::<serde_json::Value>(raw.get())
                {
                    let start = raw.get().as_ptr() as usize - body.as_ptr() as usize;
                    let end = start + raw.get().len();
                    let new = serde_json::to_vec(&s.replace(&item.placeholder, real))
                        .expect("a string serializes");
                    body.splice(start..end, new);
                }
            }
        }
        if !item.placeholder.is_empty() || matches!(item.target, Target::SetHeader { .. }) {
            reflections.push(Reflection {
                real: value.to_vec(),
                placeholder: item.placeholder.clone(),
            });
        }
    }
    Ok(reflections)
}

/// Replaces a real value reflected in a response header by its placeholder.
pub fn scrub_reflection(value: &[u8], reflections: &[Reflection]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    for r in reflections {
        let current = out.as_deref().unwrap_or(value);
        if r.real.len() >= 4 && contains_bytes(current, &r.real) {
            out = Some(replace_bytes(current, &r.real, r.placeholder.as_bytes()));
        }
        // Also the percent-encoded form (in `location`).
        if let Ok(text) = std::str::from_utf8(&r.real) {
            let encoded = path::encode_component(text);
            let current = out.as_deref().unwrap_or(value);
            if encoded != text && contains_bytes(current, encoded.as_bytes()) {
                out = Some(replace_bytes(
                    current,
                    encoded.as_bytes(),
                    r.placeholder.as_bytes(),
                ));
            }
        }
    }
    out
}

fn replace_bytes(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if !needle.is_empty() && haystack[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

/// Rewrites the values of `param` in the query of `path_and_query`, keeping the other pairs as the
/// client wrote them.
fn rewrite_query(path_and_query: &str, param: &str, placeholder: &str, real: &str) -> String {
    let Some((path, rest)) = path_and_query.split_once('?') else {
        return path_and_query.to_string();
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let mut out = format!("{path}?{}", rewrite_pairs(query, param, placeholder, real));
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Replaces the placeholder in the values of `param` in `&`-separated pairs (a query without
/// its `?` and fragment, or a form body), leaving the other pairs as written.
fn rewrite_pairs(text: &str, param: &str, placeholder: &str, real: &str) -> String {
    text.split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match (path::decode_component(k), path::decode_component(v)) {
                (Some(key), Some(value)) if key == param && value.contains(placeholder) => {
                    format!(
                        "{k}={}",
                        path::encode_component(&value.replace(placeholder, real))
                    )
                }
                _ => pair.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}
