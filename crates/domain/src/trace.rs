//! W3C Trace Context helpers.

use uuid::Uuid;

/// Build a `traceparent` for a new child span of `parent`: same trace id and
/// flags, fresh span id. Returns `None` if `parent` is not a valid version-00
/// `traceparent`.
#[must_use]
pub fn child_traceparent(parent: &str) -> Option<String> {
    let mut parts = parent.trim().split('-');
    let (version, trace_id, span_id, flags) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || version != "00"
        || !is_nonzero_hex(trace_id, 32)
        || !is_nonzero_hex(span_id, 16)
        || flags.len() != 2
        || !flags.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }

    let span: String = Uuid::new_v4().simple().to_string()[..16].to_owned();
    Some(format!(
        "00-{}-{span}-{}",
        trace_id.to_ascii_lowercase(),
        flags.to_ascii_lowercase()
    ))
}

/// Build a `traceparent` that starts a new, sampled trace.
#[must_use]
pub fn root_traceparent() -> String {
    let trace_id = Uuid::new_v4().simple().to_string();
    let span_id = &Uuid::new_v4().simple().to_string()[..16];
    format!("00-{trace_id}-{span_id}-01")
}

fn is_nonzero_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value.bytes().any(|byte| byte != b'0')
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

    #[test]
    fn root_is_a_valid_parent() {
        let root = root_traceparent();
        assert_eq!(root.len(), 55);
        assert!(child_traceparent(&root).is_some(), "{root}");
        assert_ne!(root_traceparent()[3..35], root[3..35]);
    }

    #[test]
    fn keeps_trace_id_and_flags_with_a_new_span() {
        let child = child_traceparent(PARENT).unwrap();
        let parts: Vec<_> = child.split('-').collect();
        assert_eq!(parts[0], "00");
        assert_eq!(parts[1], "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(parts[2].len(), 16);
        assert_ne!(parts[2], "b7ad6b7169203331");
        assert_eq!(parts[3], "01");
    }

    #[test]
    fn rejects_invalid_parents() {
        for bad in [
            "",
            "garbage",
            "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            "00-00000000000000000000000000000000-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-x",
        ] {
            assert_eq!(child_traceparent(bad), None, "{bad}");
        }
    }
}
