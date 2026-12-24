use crate::CoreError;

pub fn is_trojan_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{061C}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

pub fn contains_forbidden_singleline_char(s: &str) -> bool {
    s.chars().any(|ch| {
        ch == '\0'
            || (ch as u32) < 0x20
            || ch == '\x7f'
            || ('\u{0080}'..='\u{009F}').contains(&ch)
            || is_trojan_bidi_or_zero_width(ch)
    })
}

pub fn validate_clean_text(s: &str, max_bytes: usize) -> Result<&str, CoreError> {
    if s.len() > max_bytes {
        return Err(CoreError::BoundExceeded);
    }
    for ch in s.chars() {
        if ch == '\0'
            || ((ch as u32) < 0x20 && ch != '\n' && ch != '\r' && ch != '\t')
            || ch == '\x7f'
            || ('\u{0080}'..='\u{009F}').contains(&ch)
            || is_trojan_bidi_or_zero_width(ch)
        {
            return Err(CoreError::Sanitization(
                "forbidden control, NUL, or Unicode Trojan-Source character".to_string(),
            ));
        }
    }
    Ok(s)
}

pub fn validate_identifier(s: &str, max_bytes: usize) -> Result<&str, CoreError> {
    if s.is_empty() || s.len() > max_bytes {
        return Err(CoreError::Sanitization("invalid identifier length".to_string()));
    }
    if s.starts_with('.') || s.starts_with('-') || s.contains("..") {
        return Err(CoreError::Sanitization(format!(
            "forbidden identifier prefix or sequence: {s}"
        )));
    }
    if contains_forbidden_singleline_char(s) {
        return Err(CoreError::Sanitization(
            "forbidden control or bidi character in identifier".to_string(),
        ));
    }
    let valid = s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@')
    });
    if !valid {
        return Err(CoreError::Sanitization(format!(
            "invalid character in identifier: {s}"
        )));
    }
    Ok(s)
}

pub fn validate_ref_name(s: &str) -> Result<&str, CoreError> {
    if s.is_empty() || s.len() > 512 {
        return Err(CoreError::Sanitization("invalid ref name length".to_string()));
    }
    if s.starts_with('/') || s.ends_with('/') || contains_forbidden_singleline_char(s) {
        return Err(CoreError::Sanitization(
            "forbidden slash or control/bidi character in ref name".to_string(),
        ));
    }
    for seg in s.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case(".oak")
            || seg.eq_ignore_ascii_case(".git")
            || seg.contains('\\')
        {
            return Err(CoreError::Sanitization(format!(
                "forbidden ref segment: {seg}"
            )));
        }
    }
    Ok(s)
}

pub fn validate_kv_component(s: &str) -> Result<&str, CoreError> {
    if s.len() > 2048 || contains_forbidden_singleline_char(s) {
        return Err(CoreError::Sanitization(
            "forbidden NUL, control, or bidi character in catalog key component".to_string(),
        ));
    }
    Ok(s)
}
