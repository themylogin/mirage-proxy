use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::config::RedactAction;

#[derive(Debug, Serialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub kind: String,
    pub action: String,
    pub confidence: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original: Option<String>,
    pub context_snippet: String,
}

pub struct AuditLog {
    _path: PathBuf,
    log_values: bool,
    file: Mutex<Option<std::fs::File>>,
}

impl AuditLog {
    pub fn new(path: PathBuf, log_values: bool) -> Self {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .ok();

        AuditLog {
            _path: path,
            log_values,
            file: Mutex::new(file),
        }
    }

    pub fn log(
        &self,
        kind: &str,
        action: &RedactAction,
        original: &str,
        context: &str,
        confidence: f64,
    ) {
        let action_str = match action {
            RedactAction::Redact => "redacted",
            RedactAction::Mask => "masked",
            RedactAction::Warn => "warned",
            RedactAction::Ignore => "ignored",
        };

        let snippet = context_snippet(context, original);

        let entry = AuditEntry {
            timestamp: chrono::Utc::now().to_rfc3339(),
            kind: kind.to_string(),
            action: action_str.to_string(),
            confidence,
            value_hash: Some(format!("{:x}", md5::compute(original.as_bytes()))),
            original: if self.log_values {
                Some(original.to_string())
            } else {
                None
            },
            context_snippet: snippet,
        };

        if let Ok(json) = serde_json::to_string(&entry) {
            if let Ok(mut guard) = self.file.lock() {
                if let Some(ref mut f) = *guard {
                    let _ = writeln!(f, "{}", json);
                }
            }
        }
    }
}

fn context_snippet(context: &str, original: &str) -> String {
    let Some(pos) = context.find(original) else {
        return context.chars().take(80).collect();
    };
    let before = &context[..pos];
    let after = &context[pos + original.len()..];
    let start = before.char_indices().rev().nth(29).map_or(0, |(i, _)| i);
    let end = after.char_indices().nth(30).map_or(after.len(), |(i, _)| i);
    format!("{}[REDACTED]{}", &before[start..], &after[..end]).replace(original, "[REDACTED]")
}

#[cfg(test)]
mod tests {
    use super::context_snippet;

    #[test]
    fn snippet_hides_the_value_and_keeps_surroundings() {
        let token = format!("github_pat_{}", "A".repeat(82));
        let context = format!("username=themylogin\npassword={}\nhost=example.com", token);
        assert_eq!(
            context_snippet(&context, &token),
            "username=themylogin\npassword=[REDACTED]\nhost=example.com"
        );
    }

    #[test]
    fn snippet_trims_to_thirty_chars_each_side() {
        let context = format!("{}SECRETVALUE{}", "a".repeat(50), "b".repeat(50));
        assert_eq!(
            context_snippet(&context, "SECRETVALUE"),
            format!("{}[REDACTED]{}", "a".repeat(30), "b".repeat(30))
        );
    }

    #[test]
    fn snippet_hides_repeated_values() {
        assert_eq!(
            context_snippet("key=SECRETVALUE other=SECRETVALUE", "SECRETVALUE"),
            "key=[REDACTED] other=[REDACTED]"
        );
    }

    #[test]
    fn snippet_without_match_takes_eighty_chars() {
        let context = "é".repeat(100);
        assert_eq!(context_snippet(&context, "missing"), "é".repeat(80));
    }
}
