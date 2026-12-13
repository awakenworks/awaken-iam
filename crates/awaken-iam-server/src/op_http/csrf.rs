//! Same-origin CSRF guard for cookie-authenticated mutating HTTP routes.
//!
//! Enforces defense-in-depth alongside `SameSite=Lax` browser session cookies:
//! - If `Sec-Fetch-Site` is present, every value must be `"same-origin"`
//!   (case-insensitive, trimmed).
//! - If `Origin` is present, every value must parse as a valid URL whose
//!   canonical `(scheme, host, port)` origin matches `issuer`.
//! - Otherwise, if `Referer` is present, every value must parse as a valid URL
//!   whose canonical `(scheme, host, port)` origin matches `issuer`.
//! - If none of `Sec-Fetch-Site`, `Origin`, or `Referer` is present (direct
//!   non-browser API or test clients), the request is permitted.

use axum::http::{HeaderMap, StatusCode, header};
use url::Url;

const SEC_FETCH_SITE_HEADER: &str = "sec-fetch-site";

/// Verify that browser-supplied fetch metadata and origin headers on a
/// cookie-authenticated mutating request match the canonical `issuer` origin.
pub fn verify_cookie_csrf(headers: &HeaderMap, issuer: &str) -> Result<(), StatusCode> {
    let issuer_origin = Url::parse(issuer)
        .map_err(|_| StatusCode::FORBIDDEN)?
        .origin();
    if !issuer_origin.is_tuple() {
        return Err(StatusCode::FORBIDDEN);
    }

    for value in headers.get_all(SEC_FETCH_SITE_HEADER) {
        let raw = value.to_str().map_err(|_| StatusCode::FORBIDDEN)?.trim();
        if !raw.eq_ignore_ascii_case("same-origin") {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    let mut saw_origin = false;
    for value in headers.get_all(header::ORIGIN) {
        saw_origin = true;
        let raw = value.to_str().map_err(|_| StatusCode::FORBIDDEN)?.trim();
        let parsed = Url::parse(raw).map_err(|_| StatusCode::FORBIDDEN)?;
        let origin = parsed.origin();
        if !origin.is_tuple() || origin != issuer_origin {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    if !saw_origin {
        for value in headers.get_all(header::REFERER) {
            let raw = value.to_str().map_err(|_| StatusCode::FORBIDDEN)?.trim();
            let parsed = Url::parse(raw).map_err(|_| StatusCode::FORBIDDEN)?;
            let origin = parsed.origin();
            if !origin.is_tuple() || origin != issuer_origin {
                return Err(StatusCode::FORBIDDEN);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    const ISSUER: &str = "https://iam.example.test:8443";

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn allows_direct_non_browser_requests_without_origin_metadata() {
        assert_eq!(verify_cookie_csrf(&HeaderMap::new(), ISSUER), Ok(()));
    }

    #[test]
    fn allows_exact_same_origin_and_sec_fetch_site() {
        let headers = headers_with(&[
            ("origin", "https://iam.example.test:8443"),
            ("sec-fetch-site", "same-origin"),
        ]);
        assert_eq!(verify_cookie_csrf(&headers, ISSUER), Ok(()));

        // Default port normalization: https://iam.example.test:443 == https://iam.example.test.
        let default_port = headers_with(&[
            ("origin", "https://iam.example.test:443"),
            ("sec-fetch-site", " Same-Origin "),
        ]);
        assert_eq!(
            verify_cookie_csrf(&default_port, "https://iam.example.test/"),
            Ok(())
        );
    }

    #[test]
    fn allows_same_origin_referer_when_origin_is_absent() {
        let headers =
            headers_with(&[("referer", "https://iam.example.test:8443/settings/account")]);
        assert_eq!(verify_cookie_csrf(&headers, ISSUER), Ok(()));
    }

    #[test]
    fn rejects_cross_origin_null_origin_and_bad_sec_fetch_site() {
        for (label, pairs) in [
            ("evil origin", vec![("origin", "https://evil.example")]),
            ("null origin", vec![("origin", "null")]),
            (
                "scheme mismatch",
                vec![("origin", "http://iam.example.test:8443")],
            ),
            (
                "port mismatch",
                vec![("origin", "https://iam.example.test")],
            ),
            (
                "subdomain mismatch",
                vec![("origin", "https://sub.iam.example.test:8443")],
            ),
            (
                "sec-fetch-site cross-site",
                vec![("sec-fetch-site", "cross-site")],
            ),
            (
                "sec-fetch-site same-site",
                vec![("sec-fetch-site", "same-site")],
            ),
            ("sec-fetch-site none", vec![("sec-fetch-site", "none")]),
            (
                "same-origin header with cross-site sec-fetch-site",
                vec![
                    ("origin", "https://iam.example.test:8443"),
                    ("sec-fetch-site", "cross-site"),
                ],
            ),
            (
                "same-origin sec-fetch-site with evil origin",
                vec![
                    ("origin", "https://evil.example"),
                    ("sec-fetch-site", "same-origin"),
                ],
            ),
            (
                "cross-origin referer",
                vec![("referer", "https://evil.example/attack")],
            ),
            ("invalid referer", vec![("referer", "not-a-url")]),
        ] {
            let headers = headers_with(&pairs);
            assert_eq!(
                verify_cookie_csrf(&headers, ISSUER),
                Err(StatusCode::FORBIDDEN),
                "expected 403 for {label}"
            );
        }
    }

    #[test]
    fn fails_closed_on_invalid_or_opaque_issuer() {
        assert_eq!(
            verify_cookie_csrf(&HeaderMap::new(), "not-a-url"),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            verify_cookie_csrf(&HeaderMap::new(), "data:text/plain,hello"),
            Err(StatusCode::FORBIDDEN)
        );
    }
}
