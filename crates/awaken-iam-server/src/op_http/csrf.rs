//! Single authoritative same-origin CSRF guard for cookie-authenticated
//! mutating HTTP routes.
//!
//! Enforces defense-in-depth alongside `SameSite=Lax` browser session cookies:
//! - If `Sec-Fetch-Site` is present, every value must be `"same-origin"`
//!   (case-insensitive, trimmed).
//! - If `Origin` is present, there must be at most one value, it must be a
//!   strict origin (`scheme://host[:port]` with no path, query, fragment, or
//!   userinfo, and not `"null"`), and it must exact-match `issuer`'s origin.
//! - Otherwise, if `Referer` is present, there must be at most one value and
//!   its canonical `(scheme, host, port)` origin must exact-match `issuer`.
//! - [`verify_cookie_csrf`] permits requests carrying none of `Sec-Fetch-Site`,
//!   `Origin`, or `Referer` (direct non-browser API clients);
//!   [`verify_cookie_csrf_strict`] additionally requires an explicit matching
//!   `Origin` or `Referer` header (used for credential-rotation mutations).

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use url::{Origin, Url};

const SEC_FETCH_SITE_HEADER: &str = "sec-fetch-site";

fn parse_web_origin(raw: &str) -> Option<Origin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    match parsed.origin() {
        origin @ Origin::Tuple(..) => Some(origin),
        Origin::Opaque(_) => None,
    }
}

fn parse_strict_origin_header(raw: &str) -> Option<Origin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let (_, rest) = trimmed.split_once("://")?;
    if rest.contains('/') {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    match parsed.origin() {
        origin @ Origin::Tuple(..) => Some(origin),
        Origin::Opaque(_) => None,
    }
}

fn verify_cookie_csrf_inner(
    headers: &HeaderMap,
    issuer: &str,
    require_origin_or_referer: bool,
) -> Result<(), StatusCode> {
    let issuer_origin = parse_web_origin(issuer).ok_or(StatusCode::FORBIDDEN)?;

    for value in headers.get_all(SEC_FETCH_SITE_HEADER) {
        let raw = value.to_str().map_err(|_| StatusCode::FORBIDDEN)?.trim();
        if !raw.eq_ignore_ascii_case("same-origin") {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    let origins: Vec<&HeaderValue> = headers.get_all(header::ORIGIN).iter().collect();
    if !origins.is_empty() {
        if origins.len() > 1 {
            return Err(StatusCode::FORBIDDEN);
        }
        let raw = origins[0].to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        let origin = parse_strict_origin_header(raw).ok_or(StatusCode::FORBIDDEN)?;
        if origin != issuer_origin {
            return Err(StatusCode::FORBIDDEN);
        }
        return Ok(());
    }

    let referers: Vec<&HeaderValue> = headers.get_all(header::REFERER).iter().collect();
    if !referers.is_empty() {
        if referers.len() > 1 {
            return Err(StatusCode::FORBIDDEN);
        }
        let raw = referers[0].to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        let origin = parse_web_origin(raw).ok_or(StatusCode::FORBIDDEN)?;
        if origin != issuer_origin {
            return Err(StatusCode::FORBIDDEN);
        }
        return Ok(());
    }

    if require_origin_or_referer {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

/// Verify that any browser-supplied fetch metadata and origin headers on a
/// cookie-authenticated mutating request match the canonical `issuer` origin.
pub fn verify_cookie_csrf(headers: &HeaderMap, issuer: &str) -> Result<(), StatusCode> {
    verify_cookie_csrf_inner(headers, issuer, false)
}

/// Fail-closed variant of [`verify_cookie_csrf`] that additionally requires an
/// explicit matching `Origin` or `Referer` header.
pub fn verify_cookie_csrf_strict(headers: &HeaderMap, issuer: &str) -> Result<(), StatusCode> {
    verify_cookie_csrf_inner(headers, issuer, true)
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

    #[test]
    fn strict_mode_and_multi_or_path_origin_headers_fail_closed() {
        // Strict mode rejects missing Origin/Referer, accepts exact same-origin.
        assert_eq!(
            verify_cookie_csrf_strict(&HeaderMap::new(), ISSUER),
            Err(StatusCode::FORBIDDEN)
        );
        let ok_origin = headers_with(&[("origin", ISSUER)]);
        assert_eq!(verify_cookie_csrf_strict(&ok_origin, ISSUER), Ok(()));

        // Multiple Origin or Referer headers and path-bearing Origin headers fail closed.
        for (label, pairs) in [
            ("multi origin", vec![("origin", ISSUER), ("origin", ISSUER)]),
            (
                "multi referer",
                vec![
                    ("referer", "https://iam.example.test:8443/a"),
                    ("referer", "https://iam.example.test:8443/b"),
                ],
            ),
            (
                "origin with trailing slash",
                vec![("origin", "https://iam.example.test:8443/")],
            ),
            (
                "origin with path",
                vec![("origin", "https://iam.example.test:8443/v1")],
            ),
        ] {
            let headers = headers_with(&pairs);
            assert_eq!(
                verify_cookie_csrf(&headers, ISSUER),
                Err(StatusCode::FORBIDDEN),
                "expected 403 for {label}"
            );
            assert_eq!(
                verify_cookie_csrf_strict(&headers, ISSUER),
                Err(StatusCode::FORBIDDEN),
                "expected strict 403 for {label}"
            );
        }
    }
}
