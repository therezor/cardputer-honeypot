//! Elasticsearch left open: a few indices worth copying.

use super::http::{Request, Response, Site};
use super::{DATABASES, Io};
use crate::bytes::clean;
use crate::event::What;

pub struct Elastic;

impl Site for Elastic {
    fn server(&self) -> &'static str {
        "elasticsearch"
    }

    fn answer(&mut self, req: &Request, io: &mut Io) -> Response {
        let text = if req.body.is_empty() {
            req.line.clone()
        } else {
            clean(&[req.line.as_bytes(), b" ", &req.body].concat())
        };
        // The front page is a look; asking for the data isn't.
        io.saw(if req.path == "/" {
            What::Request { line: text }
        } else {
            What::Query { text }
        });
        let path = req.path.as_str();
        if path == "/" {
            Response::json(format!(
                r#"{{"name":"{}","cluster_name":"production","version":{{"number":"7.10.2","lucene_version":"8.7.0"}},"tagline":"You Know, for Search"}}"#,
                io.host.name
            ))
        } else if path.starts_with("/_cat/indices") {
            let rows: String = DATABASES
                .iter()
                .map(|d| format!("green open {d} 1 0 48210 0 31mb 31mb\n"))
                .collect();
            Response {
                kind: "text/plain; charset=UTF-8",
                ..Response::html(rows)
            }
        } else if path.starts_with("/_cluster/health") {
            Response::json(
                r#"{"cluster_name":"production","status":"green","number_of_nodes":1}"#.into(),
            )
        } else if path.ends_with("/_search") {
            Response::json(
                r#"{"took":3,"timed_out":false,"hits":{"total":{"value":0},"hits":[]}}"#.into(),
            )
        } else {
            Response::json(r#"{"error":{"type":"security_exception","reason":"action is unauthorized"},"status":403}"#.into())
                .status("403 Forbidden")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::Talk;
    use super::What;

    #[test]
    fn listing_the_indices_is_a_query() {
        let (mut t, _) = Talk::new(Kind::Elastic);
        assert!(t.text("GET / HTTP/1.1\r\n\r\n").contains("7.10.2"));
        assert!(
            t.text("GET /_cat/indices?v HTTP/1.1\r\n\r\n")
                .contains("payroll")
        );
        assert!(matches!(t.seen[0], What::Request { .. }));
        assert_eq!(
            t.seen[1],
            What::Query {
                text: "GET /_cat/indices?v".into()
            }
        );
    }
}
