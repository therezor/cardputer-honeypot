//! The login page on 80 and 8080. It never lets anyone in: there is
//! nothing behind it.

use super::http::{Request, Response, Site};
use super::{Io, Look};
use crate::bytes::{clean, unescape_form};
use crate::event::What;

pub struct Login;

/// Asked for by scanners looking for a hole, never by a browser.
const HOLES: &[&str] = &[
    "/.env",
    "/.git",
    "/.aws",
    "/boaform",
    "/cgi-bin",
    "/config",
    "/gponform",
    "/hnap1",
    "/manager",
    "/phpmyadmin",
    "/pma",
    "/shell",
    "/solr",
    "/vendor",
    "/wp-",
    "/xmlrpc",
];

fn is_attack(req: &Request) -> bool {
    let line = req.line.to_ascii_lowercase();
    let path = req.path.to_ascii_lowercase();
    HOLES.iter().any(|h| path.starts_with(h))
        || [
            "../",
            "..%2f",
            "${jndi",
            "/etc/passwd",
            "wget",
            "<script",
            "union+select",
            "union%20select",
        ]
        .iter()
        .any(|s| line.contains(s))
        || !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "POST")
}

/// The user and password fields of a form or a flat JSON body, whatever a
/// client calls them.
fn credentials(body: &[u8]) -> Option<(String, String)> {
    let mut user = None;
    let mut password = None;
    let mut put = |k: &str, v: String| {
        let k = k.to_ascii_lowercase();
        if k.contains("pass") || k.contains("pwd") || k == "psd" {
            password.get_or_insert(v);
        } else if k.contains("user") || k.contains("login") || k.contains("name") || k == "email" {
            user.get_or_insert(v);
        }
    };
    if let Ok(serde_json::Value::Object(m)) = serde_json::from_slice(body) {
        for (k, v) in m {
            if let serde_json::Value::String(v) = v {
                put(&k, clean(v.as_bytes()));
            }
        }
    } else {
        for pair in body.split(|&b| b == b'&') {
            if let Some(at) = pair.iter().position(|&b| b == b'=') {
                put(
                    &clean(&unescape_form(&pair[..at])),
                    clean(&unescape_form(&pair[at + 1..])),
                );
            }
        }
    }
    (user.is_some() || password.is_some())
        .then(|| (user.unwrap_or_default(), password.unwrap_or_default()))
}

fn page(io: &Io, wrong: bool) -> String {
    let (what, color) = match io.host.look {
        Look::Nas => ("Network Storage", "#1f6feb"),
        Look::Server => ("Administration", "#334155"),
        Look::Camera => ("Router Administration", "#0f766e"),
    };
    let name = &io.host.name;
    let error = if wrong {
        "<p class=e>Wrong user name or password.</p>"
    } else {
        ""
    };
    format!(
        "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>{name} - {what}</title><style>body{{font:16px sans-serif;background:#eef1f4;margin:0}}form{{background:#fff;width:280px;margin:12vh auto;padding:28px;border-top:4px solid {color}}}input{{display:block;width:100%;box-sizing:border-box;margin:8px 0;padding:9px}}button{{background:{color};color:#fff;border:0;padding:10px;width:100%}}.e{{color:#b91c1c}}</style></head><body><form method=post action=/login><h2>{name}</h2><p>{what}</p>{error}<input name=username placeholder=\"User name\" autofocus><input name=password type=password placeholder=Password><button>Log in</button></form></body></html>"
    )
}

impl Site for Login {
    fn server(&self) -> &'static str {
        "nginx"
    }

    fn answer(&mut self, req: &Request, io: &mut Io) -> Response {
        let tried = if req.method == "POST" {
            credentials(&req.body)
        } else {
            None
        };
        if let Some((user, password)) = tried {
            io.refuse(user, Some(password), None);
            return Response::html(page(io, true));
        }
        let line = req.line.clone();
        if is_attack(req) {
            io.saw(What::Attack { line });
            return Response::html("<h1>404 Not Found</h1>".into()).status("404 Not Found");
        }
        io.saw(What::Request { line });
        match req.path.as_str() {
            "/" | "/login" | "/index.html" | "/admin" => Response::html(page(io, false)),
            _ => Response::html("<h1>404 Not Found</h1>".into()).status("404 Not Found"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::{Talk, login};
    use super::What;

    #[test]
    fn a_browser_looks_and_a_form_logs_in() {
        let (mut t, _) = Talk::new(Kind::Web);
        let r = t.text("GET / HTTP/1.1\r\nHost: nas\r\nUser-Agent: Firefox\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200 OK\r\nServer: nginx"));
        assert!(r.contains("<h2>NAS-BACKUP</h2>"));
        let body = "username=admin&password=p%40ss";
        let post = format!(
            "POST /login HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(t.text(&post[..60]), "");
        assert!(t.text(&post[60..]).contains("Wrong user name"));
        assert_eq!(
            t.seen[0],
            What::Client {
                name: "Firefox".into()
            }
        );
        assert_eq!(
            t.seen[1],
            What::Request {
                line: "GET /".into()
            }
        );
        assert_eq!(t.seen[2], login("admin", "p@ss", false));
    }

    #[test]
    fn holes_and_basic_logins_are_told_apart() {
        let (mut t, _) = Talk::new(Kind::WebAlt);
        t.say("GET /.env HTTP/1.1\r\n\r\nGET /a?f=../../etc/passwd HTTP/1.1\r\nAuthorization: Basic YWRtaW46MTIzNA==\r\nConnection: close\r\n\r\n");
        assert_eq!(
            t.seen[0],
            What::Attack {
                line: "GET /.env".into()
            }
        );
        assert_eq!(t.seen[1], login("admin", "1234", false));
        assert!(matches!(t.seen[2], What::Attack { .. }));
        assert!(t.closed);
    }

    #[test]
    fn json_logins_count_too() {
        let (mut t, _) = Talk::new(Kind::Web);
        let body = r#"{"userName":"root","passwd":"x"}"#;
        t.say(format!(
            "POST /api/login HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
        assert_eq!(t.seen, [login("root", "x", false)]);
    }

    #[test]
    fn a_body_past_the_limit_is_refused() {
        let (mut t, _) = Talk::new(Kind::Web);
        assert!(
            t.text("POST / HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n")
                .contains("400")
        );
        assert!(t.closed);
    }
}
