//! What a successful response actually contains. An app can answer
//! HTTP 200 with an error page, the web server's default page, or a health
//! endpoint saying it is unhealthy; this catches those.

use crate::config::Target;
use serde_json::Value;

#[derive(Debug, PartialEq)]
pub struct Problem {
    pub cause: &'static str,
    pub summary: String,
    pub hint: String,
}

/// Default pages a web server shows when a hostname is not routed to any
/// site, matched on the page title.
const DEFAULT_PAGES: &[(&str, &str)] = &[
    ("welcome to nginx", "nginx's default welcome page"),
    ("apache2 ubuntu default page", "Apache's default page"),
    ("apache2 debian default page", "Apache's default page"),
    ("test page for the apache http server", "Apache's test page"),
    ("apache http server test page", "Apache's test page"),
    ("iis windows server", "IIS's default page"),
    ("caddy works!", "Caddy's default page"),
];

/// Titles that only an error page has. The ones with a status code are
/// matched anywhere in the title, the generic ones only as the whole title.
const ERROR_TITLES_CODED: &[&str] = &[
    "500 internal server error",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway time-out",
    "504 gateway timeout",
    "server error in '/' application",
];
const ERROR_TITLES_EXACT: &[&str] =
    &["internal server error", "bad gateway", "service unavailable", "gateway timeout", "application error", "error"];

/// Text that frameworks print in their crash pages.
const ERROR_MARKERS: &[(&str, &str)] = &[
    ("traceback (most recent call last)", "a Python traceback"),
    ("<b>fatal error</b>:", "a PHP fatal error"),
    ("<b>parse error</b>:", "a PHP parse error"),
    ("fatal error: uncaught", "a PHP fatal error"),
    ("whoops, looks like something went wrong", "a Laravel error page"),
    ("an unhandled exception occurred while processing the request", "an ASP.NET error page"),
];

/// The `<title>` of an HTML page, whitespace collapsed.
fn title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let t = body[start..end].split_whitespace().collect::<Vec<_>>().join(" ");
    (!t.is_empty()).then_some(t)
}

fn error_page(body: &str, host: &str) -> Option<Problem> {
    let page_title = title(body);
    let lower_title = page_title.as_deref().map(str::to_lowercase).unwrap_or_default();
    let lower = body.to_ascii_lowercase();

    let default = DEFAULT_PAGES.iter().find(|(t, _)| lower_title.contains(t)).map(|(_, what)| *what).or_else(|| {
        // Apache's bare page has no title at all.
        (lower.len() < 400 && lower.contains("<h1>it works!</h1>")).then_some("Apache's default \"It works!\" page")
    });
    if let Some(what) = default {
        return Some(Problem {
            cause: "default_page",
            summary: format!("serves {what} instead of your app"),
            hint: format!(
                "The web server answers, but {host} is not routed to your app, so it falls through to the default site. Check that the server name in the web server's config matches {host} exactly, and reload it."
            ),
        });
    }

    let titled = ERROR_TITLES_CODED.iter().any(|t| lower_title.contains(t)) || ERROR_TITLES_EXACT.contains(&lower_title.as_str());
    let marker = ERROR_MARKERS.iter().find(|(m, _)| lower.contains(m)).map(|(_, what)| *what);
    if titled || marker.is_some() {
        let what = match (&page_title, marker) {
            (_, Some(m)) => m.to_string(),
            (Some(t), None) => format!("\"{t}\""),
            (None, None) => "an error page".to_string(),
        };
        return Some(Problem {
            cause: "error_page",
            summary: format!("answers HTTP 200, but the page is {what}"),
            hint: "The tunnel works; the app is showing an error instead of the site. Check the application's logs.".into(),
        });
    }
    None
}

/// `a.b.0.c` into a JSON value.
fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').filter(|s| !s.is_empty()).try_fold(v, |cur, seg| match cur {
        Value::Object(m) => m.get(seg),
        Value::Array(a) => a.get(seg.parse::<usize>().ok()?),
        _ => None,
    })
}

fn render(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `expect_json`: `path` must be present and truthy, or `path=value` must
/// match (strings compared without quotes).
fn json_problem(body: &str, expr: &str, truncated: bool) -> Option<Problem> {
    let hint = "The site answers, but its health response says something is wrong. Check the app and what it depends on (database, queue, disk).".to_string();
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        let why = if truncated { "is too long to read as JSON" } else { "is not JSON" };
        return Some(Problem {
            cause: "json_mismatch",
            summary: format!("the response {why}, but expect_json is set"),
            hint: "Point `path` at an endpoint that returns JSON, such as /health.".into(),
        });
    };
    let (path, want) = match expr.split_once('=') {
        Some((p, w)) => (p.trim(), Some(w.trim())),
        None => (expr.trim(), None),
    };
    let Some(got) = lookup(&v, path) else {
        return Some(Problem { cause: "json_mismatch", summary: format!("`{path}` is missing from the response"), hint });
    };
    let ok = match want {
        Some(w) => render(got) == w,
        None => !matches!(got, Value::Null | Value::Bool(false)) && got != &Value::String(String::new()),
    };
    if ok {
        return None;
    }
    let summary = match want {
        Some(w) => format!("`{path}` is {}, expected {w}", render(got)),
        None => format!("`{path}` is {}", render(got)),
    };
    Some(Problem { cause: "json_mismatch", summary, hint })
}

/// Checks a 2xx response body. `truncated` says whether only its start was read.
pub fn inspect(body: &str, truncated: bool, host: &str, target: Option<&Target>, detect_error_pages: bool) -> Option<Problem> {
    let text = target.and_then(|t| t.expect_text.as_deref()).filter(|t| !t.is_empty());
    let json = target.and_then(|t| t.expect_json.as_deref()).filter(|j| !j.trim().is_empty());
    if let Some(t) = text {
        if !body.contains(t) {
            let within = if truncated { " in its first 256 kB" } else { "" };
            return Some(Problem {
                cause: "text_missing",
                summary: format!("the page does not contain \"{t}\"{within}"),
                hint: format!(
                    "The site answers, but not with the expected content. See what it serves now: curl -s https://{host}/"
                ),
            });
        }
    }
    if let Some(j) = json {
        if let Some(p) = json_problem(body, j, truncated) {
            return Some(p);
        }
    }
    // An explicit expectation that passed says more than any guess.
    if text.is_some() || json.is_some() || !detect_error_pages {
        return None;
    }
    error_page(body, host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(text: Option<&str>, json: Option<&str>) -> Target {
        Target { expect_text: text.map(Into::into), expect_json: json.map(Into::into), ..Default::default() }
    }

    #[test]
    fn real_pages_pass() {
        let page = "<!doctype html><html><head><title>Acme Dashboard</title></head><body><h1>Hello</h1></body></html>";
        assert_eq!(inspect(page, false, "a.example.com", None, true), None);
        assert_eq!(inspect("", false, "a.example.com", None, true), None);
        assert_eq!(inspect("{\"ok\":true}", false, "a.example.com", None, true), None);
        // A blog post about errors is not an error page.
        let post = "<title>Fixing 'Internal Server Error' in Django</title><p>Traceback is not shown here</p>";
        assert_eq!(inspect(post, false, "a.example.com", None, true), None);
    }

    #[test]
    fn default_and_error_pages() {
        let nginx = "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>";
        let p = inspect(nginx, true, "a.example.com", None, true).unwrap();
        assert_eq!((p.cause, p.summary.as_str()), ("default_page", "serves nginx's default welcome page instead of your app"));
        assert_eq!(
            inspect("<html><body><h1>It works!</h1></body></html>", false, "a", None, true).unwrap().cause,
            "default_page"
        );
        let gw = "<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center></body></html>";
        let p = inspect(gw, false, "a", None, true).unwrap();
        assert_eq!((p.cause, p.summary.as_str()), ("error_page", "answers HTTP 200, but the page is \"502 Bad Gateway\""));
        let py = "<pre>Traceback (most recent call last):\n  File \"app.py\"";
        assert_eq!(inspect(py, false, "a", None, true).unwrap().summary, "answers HTTP 200, but the page is a Python traceback");
        assert_eq!(inspect(gw, false, "a", None, false), None, "detection can be turned off");
    }

    #[test]
    fn expected_text() {
        let t = target(Some("Sign in"), None);
        assert_eq!(inspect("<h1>Sign in</h1>", false, "a", Some(&t), true), None);
        let p = inspect("<h1>Maintenance</h1>", true, "a.example.com", Some(&t), true).unwrap();
        assert_eq!((p.cause, p.summary.as_str()), ("text_missing", "the page does not contain \"Sign in\" in its first 256 kB"));
        // A passing expectation wins over a guess from the title.
        let t = target(Some("Bad Gateway"), None);
        assert_eq!(inspect("<title>502 Bad Gateway</title>", false, "a", Some(&t), true), None);
    }

    #[test]
    fn expected_json() {
        let body = r#"{"status":"ok","checks":{"db":true,"queue":false},"nodes":[{"up":1}],"version":""}"#;
        let ok = |e: &str| inspect(body, false, "a", Some(&target(None, Some(e))), true);
        assert_eq!(ok("status=ok"), None);
        assert_eq!(ok("checks.db"), None);
        assert_eq!(ok("checks.db=true"), None);
        assert_eq!(ok("nodes.0.up=1"), None);
        assert_eq!(ok("checks.queue").unwrap().summary, "`checks.queue` is false");
        assert_eq!(ok("status = degraded").unwrap().summary, "`status` is ok, expected degraded");
        assert_eq!(ok("checks.cache").unwrap().summary, "`checks.cache` is missing from the response");
        assert_eq!(ok("version").unwrap().cause, "json_mismatch");
        let p = inspect("<html>oops</html>", false, "a", Some(&target(None, Some("status=ok"))), true).unwrap();
        assert_eq!(p.summary, "the response is not JSON, but expect_json is set");
    }
}
