use std::sync::atomic::{AtomicU64, Ordering};

use crate::model::DomainSummary;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountSource {
    Login,
    Token,
}

impl AccountSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::Token => "Token",
        }
    }

    pub fn is_login_session(self) -> bool {
        matches!(self, Self::Login)
    }
}

/// Overwrites a string's buffer in-place before clearing it.
pub fn scrub_secret(secret: &mut String) {
    // SAFETY: Overwriting valid UTF-8 bytes with ASCII zero bytes (0x00) preserves valid UTF-8.
    unsafe {
        secret.as_bytes_mut().fill(0);
    }
    secret.clear();
}

/// Generates a unique local account identifier for an in-memory session.
pub fn generate_account_id() -> String {
    format!("acc-{}", ID_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// Builds a readable fallback label when `GET /auth/account/` is unavailable (e.g. scoped tokens).
pub fn derive_fallback_label(domains: &[DomainSummary], fallback_index: usize) -> String {
    match domains {
        [] => format!("Account {fallback_index}"),
        [only] => only.name.clone(),
        [first, rest @ ..] => format!("{} (+{})", first.name, rest.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_source_login_session_flag() {
        assert!(AccountSource::Login.is_login_session());
        assert!(!AccountSource::Token.is_login_session());
    }

    #[test]
    fn fallback_label_formats_zero_one_and_many_domains() {
        assert_eq!(derive_fallback_label(&[], 2), "Account 2");
        assert_eq!(
            derive_fallback_label(
                &[DomainSummary {
                    name: "example.com".to_owned(),
                    minimum_ttl: 3600,
                    created: None,
                    published: None,
                    touched: None,
                }],
                1
            ),
            "example.com"
        );
        assert_eq!(
            derive_fallback_label(
                &[
                    DomainSummary {
                        name: "a.example".to_owned(),
                        minimum_ttl: 3600,
                        created: None,
                        published: None,
                        touched: None,
                    },
                    DomainSummary {
                        name: "b.example".to_owned(),
                        minimum_ttl: 3600,
                        created: None,
                        published: None,
                        touched: None,
                    },
                    DomainSummary {
                        name: "c.example".to_owned(),
                        minimum_ttl: 3600,
                        created: None,
                        published: None,
                        touched: None,
                    },
                ],
                1
            ),
            "a.example (+2)"
        );
    }

    #[test]
    fn scrub_secret_zeroes_and_clears_buffer() {
        let mut secret = "super-secret-token".to_owned();
        let ptr = secret.as_ptr();
        let cap = secret.capacity();
        scrub_secret(&mut secret);
        assert!(secret.is_empty());
        let raw = unsafe { std::slice::from_raw_parts(ptr, cap.min(18)) };
        assert!(raw.iter().all(|&b| b == 0));
    }
}
