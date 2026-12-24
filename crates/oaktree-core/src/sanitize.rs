use crate::CoreError;

fn is_disguise(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2061}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

fn shapes_writing(ch: char) -> bool {
    matches!(ch, '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{061C}')
}

pub fn is_hidden(before: Option<char>, ch: char) -> bool {
    let is_after_a_letter = before.is_some_and(|ch| !ch.is_ascii() && !shapes_writing(ch));
    is_disguise(ch) || (shapes_writing(ch) && !is_after_a_letter)
}

pub fn has_hidden_chars(line: &str) -> bool {
    let mut before = None;
    line.chars().any(|ch| ch.is_control() || is_hidden(before.replace(ch), ch))
}

pub fn validate_clean_text(s: &str, max_bytes: usize) -> Result<&str, CoreError> {
    if s.len() > max_bytes {
        return Err(CoreError::BoundExceeded);
    }
    let is_unwanted = |ch: char| is_disguise(ch) || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'));
    match s.chars().find(|ch| is_unwanted(*ch)) {
        Some(ch) => Err(CoreError::Sanitization(format!(
            "the text holds the hidden character {}, which can disguise what it says",
            ch.escape_unicode()
        ))),
        None => Ok(s),
    }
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
    if has_hidden_chars(s) {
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
    if s.starts_with('/') || s.ends_with('/') || has_hidden_chars(s) {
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
    if s.len() > 2048 || has_hidden_chars(s) {
        return Err(CoreError::Sanitization(
            "forbidden NUL, control, or bidi character in catalog key component".to_string(),
        ));
    }
    Ok(s)
}
