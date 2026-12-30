//! What the caller of a tool may see of the request to the backend.
//!
//! An operator can put a secret into the userinfo, the path or the query of
//! an address, and into a header. Once a value is resolved, nothing tells a
//! secret from other text, so an answer and an error show none of them.

use mcpg_plugin_protocol::redact::redact_url_for_display;
pub use mcpg_plugin_protocol::redact::{REDACTED, redact_header_values};
use url::{Position, Url};

/// The host of `url`, or [`REDACTED`] when an `@` stands behind it. A `/`,
/// `?` or `#` in a password that is not encoded ends the authority there, and
/// what the parser takes for the host and the port is a part of the sign-in.
#[must_use]
pub fn shown_host(url: &Url) -> &str {
    match url.host_str() {
        Some(host) if !url[Position::AfterPort..].contains('@') => host,
        _ => REDACTED,
    }
}

/// `url` with its path, for a text that compares two addresses. The userinfo
/// is left out, and every query value is replaced by [`REDACTED`].
#[must_use]
pub fn shown_url_with_path(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) if shown_host(&parsed) != REDACTED => redact_url_for_display(url),
        _ => REDACTED.to_owned(),
    }
}

/// `url` with its scheme, host, port and the names of its query parameters.
/// The userinfo and the fragment are left out; the path and every query
/// value are replaced by [`REDACTED`], and so is an address whose host
/// [`shown_host`] withholds.
#[must_use]
pub fn shown_url(url: &str) -> String {
    let Ok(url) = Url::parse(url) else {
        return REDACTED.to_owned();
    };
    let host = shown_host(&url);
    if host == REDACTED {
        return REDACTED.to_owned();
    }
    let mut shown = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port() {
        shown.push_str(&format!(":{port}"));
    }
    if !matches!(url.path(), "" | "/") {
        shown.push('/');
        shown.push_str(REDACTED);
    }
    if let Some(query) = url.query() {
        let query: Vec<String> = query
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((name, _)) => format!("{name}={REDACTED}"),
                None => REDACTED.to_owned(),
            })
            .collect();
        shown.push('?');
        shown.push_str(&query.join("&"));
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_keeps_only_its_host_and_query_names() {
        for (url, shown) in [
            ("https://api.test", "https://api.test"),
            ("https://api.test/", "https://api.test"),
            (
                "https://api.test:8443/a/b",
                "https://api.test:8443/[redacted]",
            ),
            (
                "http://user:pass@api.test/a?key=k1&page=2#part",
                "http://api.test/[redacted]?key=[redacted]&page=[redacted]",
            ),
            ("https://token@[::1]:81/", "https://[::1]:81"),
            ("https://api.test?k1", "https://api.test?[redacted]"),
            ("https://api.test?k=a=b", "https://api.test?k=[redacted]"),
            ("ldap://cn:pass@dir.test/dc=a", "ldap://dir.test/[redacted]"),
            ("not an address with k1", "[redacted]"),
            ("mailto:k1", "[redacted]"),
        ] {
            assert_eq!(shown_url(url), shown, "{url}");
        }
    }

    #[test]
    fn a_sign_in_that_is_not_encoded_is_never_shown() {
        for separator in ["/", "?", "#", "@", "\\"] {
            for first in ["k1", "4711", "4711@k2"] {
                let url = format!("https://k3:{first}{separator}k4@api.test/v1");
                for shown in [shown_url(&url), shown_url_with_path(&url)] {
                    assert!(
                        !["k1", "k2", "k3", "k4", "4711"]
                            .iter()
                            .any(|k| shown.contains(k)),
                        "{url}: {shown}"
                    );
                }
            }
        }
        assert_eq!(
            shown_url_with_path("https://u:p@api.test/v1?key=k1"),
            "https://api.test/v1?key=[redacted]"
        );
    }
}
