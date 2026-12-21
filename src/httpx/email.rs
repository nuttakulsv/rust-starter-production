use super::validate::utf16_length;
use std::net::{Ipv4Addr, Ipv6Addr};

fn atom(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || "!#$%&'*+/=?^_`{|}~".contains(c)
        || ('\u{80}'..='\u{ffff}').contains(&c)
}

// A dot separates atoms only outside quotes. Quoted atoms allow escaped
// backslashes and quotes, and the same BMP range as the reference grammar.
fn local_part(value: &str) -> bool {
    let mut chars = value.chars().peekable();
    loop {
        let mut count = 0;
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') if matches!(chars.next(), Some('\\' | '"')) => (),
                    Some(c) if atom(c) || "-.(),<>[]:; @".contains(c) => (),
                    _ => return false,
                }
                count += 1;
            }
        } else {
            while chars.peek().is_some_and(|&c| atom(c) || c == '-') {
                chars.next();
                count += 1;
            }
        }
        if count == 0 {
            return false;
        }
        match chars.next() {
            None => return true,
            Some('.') => (),
            _ => return false,
        }
    }
}

pub fn valid_email(value: &str) -> bool {
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    if utf16_length(local) > 64 || !local_part(local) {
        return false;
    }
    if let Some(literal) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        return if literal
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("ipv6:"))
        {
            literal[5..].parse::<Ipv6Addr>().is_ok()
        } else {
            literal.parse::<Ipv4Addr>().is_ok()
        };
    }
    let mut length = 0;
    for label in domain.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| atom(c) || c == '-')
        {
            return false;
        }
        let size = if label.is_ascii() {
            label.len()
        } else {
            let Some(encoded) = idna::punycode::encode_str(label) else {
                return false;
            };
            4 + encoded.len()
        };
        if size > 63 {
            return false;
        }
        length += size + 1;
    }
    length <= 256
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grammar() {
        for email in [
            "a@example.com",
            "\"a.b @c\"@example.com",
            "a@[127.0.0.1]",
            "a@[IPv6:::1]",
            "a@例え.テスト",
            "a@localhost",
        ] {
            assert!(valid_email(email), "{email}");
        }
        for email in [
            "a..b@example.com",
            "a@-example.com",
            "a@x..y",
            "a@😀.com",
            "a@[999.0.0.1]",
            "a@",
        ] {
            assert!(!valid_email(email), "{email}");
        }
        assert!(!valid_email(&format!("a@{}.com", "é".repeat(64))));
    }
}
