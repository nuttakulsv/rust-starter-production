use super::{
    email::valid_email,
    problem::{FieldIssue, Problem},
};
use axum::http::StatusCode;

pub fn utf16_length(value: &str) -> usize {
    value.encode_utf16().count()
}

pub fn strip(value: &str) -> &str {
    value.trim_matches(|c: char| {
        !matches!(c, '\u{0085}' | '\u{00a0}' | '\u{2007}' | '\u{202f}')
            && (c.is_whitespace() || ('\u{001c}'..='\u{001f}').contains(&c))
    })
}

pub fn normalize_email(value: &str) -> String {
    strip(value).to_lowercase()
}

#[derive(Default)]
pub struct Validation(Vec<FieldIssue>);

impl Validation {
    pub fn add(&mut self, path: &str, message: impl Into<String>) {
        self.0.push(FieldIssue {
            path: path.into(),
            message: message.into(),
        });
    }

    pub fn name(&mut self, value: &mut Option<String>) {
        if let Some(name) = value {
            *name = strip(name).to_owned();
        }
        self.not_blank("name", value.as_deref());
        self.size("name", value.as_deref(), 0, 100);
        self.no_controls("name", value.as_deref());
    }

    pub fn not_null(&mut self, path: &str, value: Option<&str>) {
        if value.is_none() {
            self.add(path, "must not be null");
        }
    }

    pub fn not_blank(&mut self, path: &str, value: Option<&str>) {
        if value.is_none_or(|s| strip(s).is_empty()) {
            self.add(path, "must not be blank");
        }
    }

    pub fn size(&mut self, path: &str, value: Option<&str>, min: usize, max: usize) {
        if value.is_some_and(|s| !(min..=max).contains(&utf16_length(s))) {
            self.add(path, format!("size must be between {min} and {max}"));
        }
    }

    pub fn no_controls(&mut self, path: &str, value: Option<&str>) {
        if value.is_some_and(|s| s.chars().any(char::is_control)) {
            self.add(path, "must not contain control characters");
        }
    }

    pub fn email(&mut self, path: &str, value: Option<&str>) {
        if value.is_some_and(|s| !s.is_empty() && !valid_email(s)) {
            self.add(path, "must be a well-formed email address");
        }
    }

    pub fn range(&mut self, path: &str, value: i64, min: i64, max: i64) {
        if value < min {
            self.add(path, format!("must be greater than or equal to {min}"));
        }
        if value > max {
            self.add(path, format!("must be less than or equal to {max}"));
        }
    }

    pub fn query_range(
        &mut self,
        path: &str,
        value: Option<&str>,
        default: i32,
        min: i32,
        max: i32,
    ) -> i32 {
        let Some(value) = value else { return default };
        match value.parse::<i32>() {
            Ok(number) => {
                self.range(path, number.into(), min.into(), max.into());
                number
            }
            Err(_) => {
                self.invalid_value(path);
                default
            }
        }
    }

    pub fn invalid_value(&mut self, path: &str) {
        self.add(path, "has an invalid value");
    }

    pub fn issues(mut self) -> Vec<FieldIssue> {
        self.0.sort_by(|a, b| a.path.cmp(&b.path));
        self.0
    }

    pub fn finish(self) -> Result<(), Box<Problem>> {
        let issues = self.issues();
        if issues.is_empty() {
            return Ok(());
        }
        let mut problem = Problem::new(
            StatusCode::BAD_REQUEST,
            "VALIDATION_FAILED",
            "Request validation failed",
        );
        problem.errors = issues;
        Err(Box::new(problem))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_and_overflowing_integers() {
        for value in ["abc", "", "2147483648", "-2147483649"] {
            let mut v = Validation::default();
            assert_eq!(v.query_range("page", Some(value), 1, 1, 1_000_000), 1);
            assert_eq!(v.issues()[0].message, "has an invalid value");
        }
        let mut v = Validation::default();
        assert_eq!(v.query_range("page", None, 1, 1, 1_000_000), 1);
        assert_eq!(v.query_range("limit", Some("101"), 20, 1, 100), 101);
        assert_eq!(v.issues()[0].message, "must be less than or equal to 100");
    }

    #[test]
    fn java_semantics_and_stable_issues() {
        assert_eq!(utf16_length("😀สมชาย"), 7);
        assert_eq!(strip("\u{001c}  สมชาย\u{2003}"), "สมชาย");
        for s in ["\u{0085}", "\u{00a0}", "\u{2007}", "\u{202f}"] {
            assert_eq!(strip(s), s);
        }
        assert_eq!(normalize_email(" İ@EXAMPLE.COM "), "i\u{0307}@example.com");
        let mut v = Validation::default();
        v.not_null("password", None);
        v.not_blank("name", Some(""));
        v.size("name", Some("😀😀😀😀😀"), 0, 8);
        v.no_controls("name", Some("a\0b"));
        v.email("email", Some("invalid-email"));
        v.range("limit", 0, 1, 100);
        let issues = v.finish().unwrap_err().errors;
        assert_eq!(
            issues
                .iter()
                .map(|i| (&*i.path, &*i.message))
                .collect::<Vec<_>>(),
            [
                ("email", "must be a well-formed email address"),
                ("limit", "must be greater than or equal to 1"),
                ("name", "must not be blank"),
                ("name", "size must be between 0 and 8"),
                ("name", "must not contain control characters"),
                ("password", "must not be null"),
            ]
        );
        let mut v = Validation::default();
        v.email("email", Some("somchai@例え.テスト"));
        v.size("password", Some("        "), 8, 256);
        assert!(v.finish().is_ok());
    }
}
