//! Docker's API left open, which crypto miners look for: they start a
//! container of their own on it.

use super::Io;
use super::http::{Request, Response, Site};
use crate::bytes::clean;
use crate::event::What;

pub struct Docker;

const ID: &str = "8f1d6f0c3b7a4e55a1c29b7705d0c5a4e2f3b1907c6d8e4fa5b6c7d8e9f00112";

impl Site for Docker {
    fn server(&self) -> &'static str {
        "Docker/20.10.24 (linux)"
    }

    fn type_first(&self) -> bool {
        true
    }

    fn answer(&mut self, req: &Request, io: &mut Io) -> Response {
        // /v1.41/containers/json is /containers/json.
        let path = match req.path.strip_prefix("/v1.") {
            Some(rest) => rest.find('/').map_or("/", |at| &rest[at..]),
            None => &req.path,
        };
        let line = if req.body.is_empty() {
            req.line.clone()
        } else {
            clean(&[req.line.as_bytes(), b" ", &req.body].concat())
        };
        io.saw(if req.method == "GET" || req.method == "HEAD" {
            What::Request { line }
        } else {
            What::Command { line }
        });
        match path {
            "/_ping" => Response {
                kind: "text/plain; charset=utf-8",
                ..Response::html("OK".into())
            },
            "/version" => Response::json(
                r#"{"Version":"20.10.24","ApiVersion":"1.41","MinAPIVersion":"1.12","Os":"linux","Arch":"amd64","KernelVersion":"6.1.0-28-amd64"}"#.into(),
            ),
            "/info" => Response::json(format!(
                r#"{{"Containers":2,"ContainersRunning":2,"Images":5,"Name":"{}","OperatingSystem":"Debian GNU/Linux 12","NCPU":4}}"#,
                io.host.name
            )),
            "/containers/json" => Response::json(format!(
                r#"[{{"Id":"{ID}","Names":["/payroll-db"],"Image":"postgres:13","State":"running","Status":"Up 41 days"}}]"#
            )),
            "/images/json" => Response::json(r#"[{"RepoTags":["postgres:13"]}]"#.into()),
            "/containers/create" => {
                Response::json(format!(r#"{{"Id":"{ID}","Warnings":[]}}"#)).status("201 Created")
            }
            "/images/create" => Response::json(r#"{"status":"Pull complete"}"#.into()),
            p if req.method == "POST" && p.starts_with("/containers/") => {
                Response::json(String::new()).status("204 No Content")
            }
            _ => Response::json(r#"{"message":"page not found"}"#.into()).status("404 Not Found"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::Talk;
    use super::What;

    #[test]
    fn logs_the_container_they_try_to_start() {
        let (mut t, _) = Talk::new(Kind::Docker);
        assert!(
            t.text("GET /v1.41/version HTTP/1.1\r\n\r\n")
                .contains("20.10.24")
        );
        let body = r#"{"Image":"xmrig/xmrig"}"#;
        let r = t.text(format!(
            "POST /v1.41/containers/create HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
        assert!(r.starts_with("HTTP/1.1 201 Created"));
        assert!(matches!(&t.seen[1], What::Command { line } if line.contains("xmrig/xmrig")));
    }
}
