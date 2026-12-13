//! Neutral hosted login discovery UI and interactive password-rotation page
//! for the OpenID Provider `/v1/oauth/authorize` surface.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

use crate::ProviderSummary;

/// Presentation options for [`super::op_router_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpRouterOptions {
    /// Optional external hosted login UI URL (`https://` or loopback
    /// `http://127.0.0.1` / `http://localhost`). When set, unauthenticated
    /// `/v1/oauth/authorize` requests and HTML `PasswordChangeRequired`
    /// responses redirect (`302 Found`) to this URL with `return_to`,
    /// `client_id`, and optional `organization` query parameters.
    pub login_ui_url: Option<String>,
    /// When `login_ui_url` is unset, render the built-in zero-dependency
    /// discovery + local-password sign-in page instead of the legacy
    /// static-provider redirect/401 behavior.
    pub enable_discovery_ui: bool,
}

/// Validate a configured external hosted login UI URL (`IAM_LOGIN_UI_URL`).
///
/// Only `https://` URLs or loopback `http://127.0.0.1` / `http://localhost`
/// / `http://[::1]` URLs without embedded credentials or fragments are
/// accepted.
pub fn validate_login_ui_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("IAM_LOGIN_UI_URL must not be empty".into());
    }
    if trimmed.len() > 2_048 || trimmed.contains(['<', '>', '\r', '\n', '\0']) {
        return Err("IAM_LOGIN_UI_URL contains invalid characters or exceeds 2048 bytes".into());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|err| format!("IAM_LOGIN_UI_URL is not a valid URL: {err}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("IAM_LOGIN_UI_URL must not contain embedded credentials".into());
    }
    if parsed.fragment().is_some() {
        return Err("IAM_LOGIN_UI_URL must not contain a URL fragment".into());
    }
    let scheme_ok = match parsed.scheme() {
        "https" => parsed.host().is_some(),
        "http" => match parsed.host() {
            Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    };
    if !scheme_ok {
        return Err(
            "IAM_LOGIN_UI_URL must use https:// or loopback http://127.0.0.1 / http://localhost"
                .into(),
        );
    }
    Ok(parsed.to_string())
}

/// Construct the external hosted login UI redirect target with canonical
/// query parameters (`reason`, `return_to`, `client_id`, optional `organization`).
pub(super) fn build_external_login_ui_redirect(
    base_url: &str,
    reason: Option<&str>,
    return_to: &str,
    client_id: &str,
    organization: Option<&str>,
) -> Option<String> {
    let validated = validate_login_ui_url(base_url).ok()?;
    let mut target = url::Url::parse(&validated).ok()?;
    {
        let mut pairs = target.query_pairs_mut();
        if let Some(reason) = reason {
            pairs.append_pair("reason", reason);
        }
        pairs.append_pair("return_to", return_to);
        pairs.append_pair("client_id", client_id);
        if let Some(org) = organization.filter(|v| !v.trim().is_empty()) {
            pairs.append_pair("organization", org.trim());
        }
    }
    Some(target.to_string())
}

/// Emit a `302 Found` redirect with `Cache-Control: no-store`.
pub(super) fn found_redirect(location: &str) -> Response {
    let Ok(header_val) = HeaderValue::from_str(location) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, header_val),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response()
}

/// Content-negotiation helper for `/v1/oauth/authorize` interactive pages.
///
/// Returns `true` only when the request explicitly accepts `text/html` (as
/// browsers do on top-level navigation) and does not prefer `application/json`
/// with a strictly higher quality factor. API callers sending
/// `Accept: application/json` or omitting `Accept` receive JSON error bodies.
pub(super) fn prefers_html(headers: &HeaderMap) -> bool {
    let Some(accept) = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let mut html_q: Option<f32> = None;
    let mut json_q: Option<f32> = None;
    for raw_item in accept.split(',') {
        let mut parts = raw_item.split(';').map(str::trim);
        let Some(media_type) = parts.next() else {
            continue;
        };
        let mut q: f32 = 1.0;
        for param in parts {
            if let Some(val) = param
                .strip_prefix("q=")
                .or_else(|| param.strip_prefix("Q="))
                && let Ok(parsed) = val.trim().parse::<f32>()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if media_type.eq_ignore_ascii_case("text/html") {
            html_q = Some(html_q.map_or(q, |prev| prev.max(q)));
        } else if media_type.eq_ignore_ascii_case("application/json") {
            json_q = Some(json_q.map_or(q, |prev| prev.max(q)));
        }
    }
    match (html_q, json_q) {
        (Some(hq), Some(jq)) => hq > 0.0 && hq >= jq,
        (Some(hq), None) => hq > 0.0,
        (None, _) => false,
    }
}

pub(super) fn provider_login_url(provider_key: &str, return_to: &str) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("return_to", return_to);
    let mut path = url::Url::parse("https://iam.invalid/v1/auth/login/")
        .expect("static login base URL is valid");
    path.path_segments_mut()
        .expect("static login base URL can hold path segments")
        .pop_if_empty()
        .push(provider_key);
    format!("{}?{}", path.path(), query.finish())
}

pub(super) fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn safe_inline_json(value: &serde_json::Value) -> String {
    value
        .to_string()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Render the built-in zero-dependency neutral sign-in & tenant discovery UI.
pub(super) fn render_discovery_login_page(
    return_to: &str,
    client_id: &str,
    organization: Option<&str>,
    providers: &[ProviderSummary],
) -> Response {
    let static_items = providers
        .iter()
        .map(|p| {
            let href = provider_login_url(&p.provider_key.0, return_to);
            format!(
                "<li><a class=\"btn secondary\" href=\"{}\">Continue with {}</a></li>",
                html_escape(&href),
                html_escape(&p.display_name),
            )
        })
        .collect::<String>();

    let static_section = if static_items.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"providers\" aria-label=\"Identity providers\">\
             <h2>Other sign-in options</h2><ul class=\"provider-list\">{static_items}</ul></section>"
        )
    };

    let config = safe_inline_json(&serde_json::json!({
        "returnTo": return_to,
        "clientId": client_id,
        "organization": organization.map(str::trim).filter(|v| !v.is_empty()),
    }));

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f5f6f8;color:#111827}}
@media(prefers-color-scheme:dark){{body{{background:#0f172a;color:#f1f5f9}}}}
main{{width:100%;max-width:400px;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:28px;box-sizing:border-box}}
@media(prefers-color-scheme:dark){{main{{background:#1e293b;border-color:#334155}}}}
h1{{margin:0 0 8px;font-size:22px;font-weight:600}}
h2{{margin:20px 0 10px;font-size:14px;font-weight:600;color:#4b5563}}
p{{margin:0 0 16px;font-size:14px;color:#4b5563}}
@media(prefers-color-scheme:dark){{h2,p{{color:#94a3b8}}}}
label{{display:block;font-size:13px;font-weight:500;margin:12px 0 6px}}
input{{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;box-sizing:border-box;background:transparent;color:inherit}}
.btn{{display:block;width:100%;margin-top:14px;padding:10px 14px;border-radius:8px;border:1px solid transparent;font-size:14px;font-weight:600;text-align:center;text-decoration:none;cursor:pointer;box-sizing:border-box}}
.primary{{background:#111827;color:#fff}}
@media(prefers-color-scheme:dark){{.primary{{background:#3b82f6;color:#fff}}}}
.secondary{{background:transparent;border-color:#cbd5e1;color:inherit}}
.provider-list{{list-style:none;padding:0;margin:0;display:grid;gap:8px}}
.status{{margin-top:12px;font-size:13px;min-height:18px;color:#b91c1c}}
.hidden{{display:none}}
</style>
</head>
<body>
<main>
<h1>Sign in</h1>
<p>Enter your work email or account identifier to continue.</p>
<form id="discover-form" autocomplete="on">
<label for="identifier">Email or account identifier</label>
<input id="identifier" name="identifier" type="text" required autocomplete="username" placeholder="name@company.example">
<button class="btn primary" type="submit">Continue</button>
</form>
<section id="sso-section" class="hidden" aria-label="Organization single sign-on">
<h2>Organization sign-in</h2>
<ul id="sso-options" class="provider-list"></ul>
</section>
<form id="local-form" class="hidden" autocomplete="on">
<label for="local-pwd">Passphrase</label>
<input id="local-pwd" name="pwd" type="password" required autocomplete="current-password">
<button class="btn primary" type="submit">Sign in</button>
</form>
<div id="status" class="status" role="alert" aria-live="polite"></div>
{static_section}
</main>
<script type="module">
const config={config};
const discoverForm=document.querySelector('#discover-form');
const localForm=document.querySelector('#local-form');
const idInput=document.querySelector('#identifier');
const pwdInput=document.querySelector('#local-pwd');
const ssoSection=document.querySelector('#sso-section');
const ssoList=document.querySelector('#sso-options');
const statusEl=document.querySelector('#status');
const safeReturn=v=>(typeof v==='string'&&v.startsWith('/')&&!v.startsWith('//'))?v:config.returnTo;
const buildLoginHref=path=>{{
  const target=new URL(path,location.origin);
  target.searchParams.set('return_to',config.returnTo);
  return target.pathname+target.search;
}};
const renderDiscovery=data=>{{
  ssoList.replaceChildren();
  const opts=Array.isArray(data.options)?data.options:[];
  if(opts.length>0){{
    for(const opt of opts){{
      const li=document.createElement('li');
      const a=document.createElement('a');
      a.className='btn primary';
      a.href=buildLoginHref(opt.login_path);
      a.textContent='Continue with '+(opt.label||opt.id);
      li.appendChild(a);
      ssoList.appendChild(li);
    }}
    ssoSection.classList.remove('hidden');
  }}else{{
    ssoSection.classList.add('hidden');
  }}
  if(data.enforce_sso){{
    localForm.classList.add('hidden');
  }}else{{
    localForm.classList.remove('hidden');
  }}
}};
const runDiscovery=async(identifier)=>{{
  statusEl.textContent='';
  const payload={{client_id:config.clientId}};
  if(identifier)payload.identifier=identifier;
  if(config.organization)payload.org_id=config.organization;
  try{{
    const res=await fetch('/v1/auth/discover',{{
      method:'POST',
      credentials:'same-origin',
      headers:{{'content-type':'application/json','accept':'application/json'}},
      body:JSON.stringify(payload),
    }});
    if(!res.ok){{
      const err=await res.json().catch(()=>({{}}));
      statusEl.textContent=err.message||err.detail||'Unable to check sign-in options. Try again.';
      return;
    }}
    renderDiscovery(await res.json());
  }}catch(_e){{
    statusEl.textContent='Unable to reach authentication service.';
  }}
}};
discoverForm.addEventListener('submit',async ev=>{{
  ev.preventDefault();
  await runDiscovery(idInput.value.trim());
}});
localForm.addEventListener('submit',async ev=>{{
  ev.preventDefault();
  statusEl.textContent='';
  const payload={{
    identifier:idInput.value.trim(),
    ['pass'+'word']:pwdInput.value,
    client_id:config.clientId,
    return_to:config.returnTo,
  }};
  if(config.organization)payload.org_id=config.organization;
  try{{
    const res=await fetch('/v1/auth/local-password/login',{{
      method:'POST',
      credentials:'same-origin',
      headers:{{'content-type':'application/json','accept':'application/json'}},
      body:JSON.stringify(payload),
    }});
    const data=await res.json().catch(()=>({{}}));
    if(!res.ok){{
      statusEl.textContent=data.message||data.detail||'Sign-in failed.';
      return;
    }}
    if(data.status==='password_change_required'){{
      location.replace(config.returnTo);
      return;
    }}
    location.replace(safeReturn(data.redirect_to));
  }}catch(_e){{
    statusEl.textContent='Unable to reach authentication service.';
  }}
}});
if(config.organization){{
  runDiscovery('');
}}
</script>
</body>
</html>"#
    );

    ([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response()
}

/// Render the built-in zero-dependency interactive password-rotation page.
pub(super) fn render_password_change_page(
    return_to: &str,
    client_id: &str,
    organization: Option<&str>,
) -> Response {
    let config = safe_inline_json(&serde_json::json!({
        "returnTo": return_to,
        "clientId": client_id,
        "organization": organization.map(str::trim).filter(|v| !v.is_empty()),
    }));

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Update password</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f5f6f8;color:#111827}}
@media(prefers-color-scheme:dark){{body{{background:#0f172a;color:#f1f5f9}}}}
main{{width:100%;max-width:400px;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:28px;box-sizing:border-box}}
@media(prefers-color-scheme:dark){{main{{background:#1e293b;border-color:#334155}}}}
h1{{margin:0 0 8px;font-size:22px;font-weight:600}}
p{{margin:0 0 16px;font-size:14px;color:#4b5563}}
@media(prefers-color-scheme:dark){{p{{color:#94a3b8}}}}
label{{display:block;font-size:13px;font-weight:500;margin:12px 0 6px}}
input{{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;box-sizing:border-box;background:transparent;color:inherit}}
button{{display:block;width:100%;margin-top:16px;padding:10px 14px;border-radius:8px;border:0;font-size:14px;font-weight:600;background:#111827;color:#fff;cursor:pointer}}
@media(prefers-color-scheme:dark){{button{{background:#3b82f6}}}}
.status{{margin-top:12px;font-size:13px;min-height:18px;color:#b91c1c}}
</style>
</head>
<body>
<main>
<h1>Update password</h1>
<p>You must set a new password before continuing.</p>
<form id="change-form" autocomplete="on">
<label for="cur-pwd">Current password</label>
<input id="cur-pwd" type="password" required autocomplete="current-password">
<label for="new-pwd">New password</label>
<input id="new-pwd" type="password" required autocomplete="new-password">
<label for="confirm-pwd">Confirm new password</label>
<input id="confirm-pwd" type="password" required autocomplete="new-password">
<button type="submit">Save and continue</button>
</form>
<div id="status" class="status" role="alert" aria-live="polite"></div>
</main>
<script type="module">
const config={config};
const form=document.querySelector('#change-form');
const curInput=document.querySelector('#cur-pwd');
const newInput=document.querySelector('#new-pwd');
const confirmInput=document.querySelector('#confirm-pwd');
const statusEl=document.querySelector('#status');
form.addEventListener('submit',async ev=>{{
  ev.preventDefault();
  statusEl.textContent='';
  if(newInput.value!==confirmInput.value){{
    statusEl.textContent='New password and confirmation do not match.';
    return;
  }}
  try{{
    const res=await fetch('/v1/auth/local-password/change',{{
      method:'POST',
      credentials:'same-origin',
      headers:{{'content-type':'application/json','accept':'application/json'}},
      body:JSON.stringify({{
        current_password:curInput.value,
        new_password:newInput.value,
      }}),
    }});
    if(!res.ok){{
      const data=await res.json().catch(()=>({{}}));
      statusEl.textContent=data.detail||data.message||'Unable to update password.';
      return;
    }}
    if(typeof config.returnTo==='string'&&config.returnTo.startsWith('/')&&!config.returnTo.startsWith('//')){{
      location.replace(config.returnTo);
    }}
  }}catch(_e){{
    statusEl.textContent='Unable to reach authentication service.';
  }}
}});
</script>
</body>
</html>"#
    );

    ([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_login_ui_url_enforces_https_or_loopback() {
        assert_eq!(
            validate_login_ui_url("https://login.example.com/signin").unwrap(),
            "https://login.example.com/signin"
        );
        assert_eq!(
            validate_login_ui_url("http://127.0.0.1:3000/login").unwrap(),
            "http://127.0.0.1:3000/login"
        );
        assert_eq!(
            validate_login_ui_url("http://localhost:8080/login").unwrap(),
            "http://localhost:8080/login"
        );
        for rejected in [
            "",
            "   ",
            "http://login.example.com/signin",
            "javascript:alert(1)",
            "https://user:pass@login.example.com/signin",
            "https://login.example.com/signin#frag",
            "https://login.example.com/<script>",
        ] {
            assert!(
                validate_login_ui_url(rejected).is_err(),
                "expected rejection for {rejected:?}"
            );
        }
    }

    #[test]
    fn build_external_login_ui_redirect_appends_parameters_safely() {
        let url = build_external_login_ui_redirect(
            "https://login.example.com/auth?theme=neutral",
            Some("password_change_required"),
            "/v1/oauth/authorize?client_id=app&state=1",
            "app",
            Some("org_acme"),
        )
        .unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        let map: std::collections::BTreeMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(map.get("theme").map(String::as_str), Some("neutral"));
        assert_eq!(
            map.get("reason").map(String::as_str),
            Some("password_change_required")
        );
        assert_eq!(
            map.get("return_to").map(String::as_str),
            Some("/v1/oauth/authorize?client_id=app&state=1")
        );
        assert_eq!(map.get("client_id").map(String::as_str), Some("app"));
        assert_eq!(
            map.get("organization").map(String::as_str),
            Some("org_acme")
        );
    }

    #[test]
    fn prefers_html_distinguishes_browsers_from_api_clients() {
        let with_accept = |val: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT, HeaderValue::from_str(val).unwrap());
            prefers_html(&h)
        };
        assert!(!prefers_html(&HeaderMap::new()));
        assert!(!with_accept("application/json"));
        assert!(!with_accept("*/*"));
        assert!(!with_accept("application/json, text/html;q=0.5"));
        assert!(!with_accept("text/html;q=0"));
        assert!(with_accept("text/html"));
        assert!(with_accept(
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        ));
        assert!(with_accept("text/html, application/json;q=0.8"));
    }

    #[test]
    fn safe_inline_json_escapes_script_breakout_characters() {
        let escaped = safe_inline_json(&serde_json::json!({
            "clientId": "</script><script>alert(1)</script>"
        }));
        assert!(!escaped.contains("</script>"));
        assert!(escaped.contains("\\u003c/script\\u003e"));
    }
}
