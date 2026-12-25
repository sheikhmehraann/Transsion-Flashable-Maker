pub fn sanitize_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '(' | ')') {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

pub fn format_flashable_filename(codename: &str, version: &str) -> String {
    let primary_code = codename
        .split(',')
        .next()
        .map(sanitize_token)
        .unwrap_or_default();
    let code = if primary_code.is_empty() {
        "device".to_string()
    } else {
        primary_code
    };

    let mut ver = sanitize_token(version);
    let prefix = format!("{}-", code);
    if ver.len() > prefix.len() && ver[..prefix.len()].eq_ignore_ascii_case(&prefix) {
        ver = ver[prefix.len()..].to_string();
    }

    if ver.is_empty() {
        format!("{}-Flashable.zip", code)
    } else {
        format!("{}-{}-Flashable.zip", code, ver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_x6871_name_exact() {
        assert_eq!(
            format_flashable_filename("X6871", "16.3.0.155SP22(IN009PF001AZ)"),
            "X6871-16.3.0.155SP22(IN009PF001AZ)-Flashable.zip"
        );
    }
}
