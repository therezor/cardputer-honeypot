//! Telegram, through `curl`. The token goes in on curl's stdin, never in
//! its arguments, where any program could read it.

use crate::bytes::clean;
use serde_json::Value;

/// How this app's keyring entry is found.
pub const SECRET: &[(&str, &str)] = &[("app", "honeypot"), ("use", "telegram")];
pub const SECRET_LABEL: &str = "Honeypot's Telegram bot";

/// What the keyring keeps: who sends, and to whom.
#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    pub token: String,
    pub chat: i64,
    /// The bot's user name, and the first name of whoever paired it.
    pub bot: String,
    pub to: String,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Account(@{} to {})", self.bot, self.to)
    }
}

impl Account {
    pub fn to_secret(&self) -> String {
        format!("{}\n{}\n{}\n{}", self.token, self.chat, self.bot, self.to)
    }

    pub fn from_secret(s: &str) -> Option<Account> {
        let mut l = s.lines();
        let token = l.next().filter(|t| token_ok(t))?.to_string();
        let chat = l.next()?.parse().ok()?;
        let bot = l.next().filter(|b| bot_ok(b))?.to_string();
        let to = l.next().unwrap_or_default().to_string();
        Some(Account {
            token,
            chat,
            bot,
            to,
        })
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        gh0st_app::secret::wipe(&mut std::mem::take(&mut self.token).into_bytes());
    }
}

/// `123456789:AAF...`, as @BotFather gives it. Anything else never reaches
/// curl, so nothing typed here can change the request.
pub fn token_ok(t: &str) -> bool {
    let Some((id, key)) = t.split_once(':') else {
        return false;
    };
    (5..=16).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && (30..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The token in whatever was pasted: BotFather's whole message, say.
pub fn find_token(text: &str) -> Option<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-')))
        .find(|w| token_ok(w))
        .map(Into::into)
}

fn bot_ok(b: &str) -> bool {
    (3..=64).contains(&b.len()) && b.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A value inside double quotes in curl's config format.
fn quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => {}
            c => out.push(c),
        }
    }
    out
}

/// Telegram's own limit on a message, in characters.
const TEXT_MAX: usize = 4000;

/// The line curl ends its output with.
const STATUS: &str = "honeypot-http ";

fn config(token: &str, method: &str, seconds: u32, fields: &[(&str, &str)]) -> String {
    debug_assert!(token_ok(token));
    let mut c = format!(
        "url = \"https://api.telegram.org/bot{token}/{method}\"\n\
         silent\nshow-error\nproto = \"=https\"\nconnect-timeout = 15\nmax-time = {seconds}\n\
         write-out = \"\\n{STATUS}%{{http_code}}\\n\"\n"
    );
    for (k, v) in fields {
        c.push_str(&format!("data-urlencode = \"{k}={}\"\n", quoted(v)));
    }
    c
}

/// What to give curl on stdin, each with `--config -` as its arguments.
pub fn get_me(token: &str) -> String {
    config(token, "getMe", 30, &[])
}

pub fn send_message(a: &Account, text: &str) -> String {
    let text: String = text.chars().take(TEXT_MAX).collect();
    let chat = a.chat.to_string();
    config(
        &a.token,
        "sendMessage",
        30,
        &[
            ("chat_id", &chat),
            ("text", &text),
            ("link_preview_options", "{\"is_disabled\":true}"),
        ],
    )
}

/// Waits up to `POLL` seconds for the user to press Start.
pub fn get_updates(token: &str, offset: i64) -> String {
    let (offset, wait) = (offset.to_string(), POLL.to_string());
    config(
        token,
        "getUpdates",
        POLL + 15,
        &[
            ("offset", &offset),
            ("timeout", &wait),
            ("allowed_updates", "[\"message\"]"),
        ],
    )
}

const POLL: u32 = 25;

/// Sends a file. The path is ours, never a stranger's.
pub fn send_document(a: &Account, path: &str, caption: &str) -> String {
    let mut c = config(&a.token, "sendDocument", 120, &[]);
    c.push_str(&format!("form-string = \"chat_id={}\"\n", a.chat));
    c.push_str(&format!("form-string = \"caption={}\"\n", quoted(caption)));
    c.push_str(&format!(
        "form = \"document=@\\\"{}\\\"\"\n",
        quoted(&quoted(path))
    ));
    c
}

/// How a call ended.
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Ok(Value),
    /// No answer at all: try again later.
    Offline,
    /// Telegram asks for this many seconds of quiet.
    Slow(u64),
    /// The token is wrong or was revoked.
    BadToken,
    /// The user blocked the bot, or deleted the chat.
    NoChat,
    /// Another program reads this bot's messages.
    Busy,
    Failed(String),
}

impl Reply {
    /// From all curl printed.
    pub fn read(output: &str) -> Reply {
        let (body, code) = match output.rsplit_once(STATUS) {
            Some((b, c)) => (b, c.trim().parse::<u16>().unwrap_or(0)),
            None => (output, 0),
        };
        if code == 0 {
            return Reply::Offline;
        }
        // An error of curl's own may come first, on a line by itself.
        let v = body
            .lines()
            .rev()
            .find_map(|l| serde_json::from_str::<Value>(l).ok())
            .unwrap_or(Value::Null);
        let text = v["description"].as_str().unwrap_or_default();
        match code {
            200 if v["ok"] == true => Reply::Ok(v["result"].clone()),
            401 | 404 => Reply::BadToken,
            403 => Reply::NoChat,
            400 if text.contains("chat not found") => Reply::NoChat,
            409 => Reply::Busy,
            429 => Reply::Slow(
                v["parameters"]["retry_after"]
                    .as_u64()
                    .unwrap_or(30)
                    .min(3600),
            ),
            500.. => Reply::Offline,
            _ => Reply::Failed(if text.is_empty() {
                format!("Telegram said {code}")
            } else {
                clean(text.as_bytes())
            }),
        }
    }
}

/// The bot's user name from `getMe`.
pub fn bot_name(v: &Value) -> Option<String> {
    v["username"].as_str().filter(|b| bot_ok(b)).map(Into::into)
}

/// The next offset, and who sent `/start <code>`: the chat and a first name.
/// Only a private chat pairs: a group would show alerts to all of it.
pub fn paired(v: &Value, code: &str) -> (Option<i64>, Option<(i64, String)>) {
    let mut next = None;
    let mut who = None;
    for u in v.as_array().into_iter().flatten() {
        if let Some(id) = u["update_id"].as_i64() {
            next = next.max(id.checked_add(1));
        }
        let m = &u["message"];
        let text = m["text"].as_str().unwrap_or_default();
        if m["chat"]["type"] == "private"
            && text.split_whitespace().eq(["/start", code])
            && let Some(chat) = m["chat"]["id"].as_i64()
        {
            let name = m["from"]["first_name"].as_str().unwrap_or("you");
            let name: String = clean(name.as_bytes()).chars().take(24).collect();
            who = Some((chat, name));
        }
    }
    (next, who)
}

pub fn start_link(bot: &str, code: &str) -> String {
    format!("https://t.me/{bot}?start={code}")
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const TOKEN: &str = "123456789:AAFakeFakeFakeFakeFakeFakeFakeFake12";

    fn account() -> Account {
        Account {
            token: TOKEN.into(),
            chat: 42,
            bot: "my_bot".into(),
            to: "Sam".into(),
        }
    }

    #[test]
    fn tokens_are_found_in_a_pasted_message() {
        let text = format!("Use this token to access the HTTP API:\n{TOKEN}\nKeep it safe.");
        assert_eq!(find_token(&text).as_deref(), Some(TOKEN));
        for bad in [
            "",
            "1:x",
            "123456789:has space aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "abc:def",
        ] {
            assert_eq!(find_token(bad), None);
        }
        assert!(!token_ok(&format!("{TOKEN}\"")));
        assert!(!token_ok(&format!("{TOKEN}\nurl")));
    }

    #[test]
    fn a_strangers_text_cannot_leave_its_quotes() {
        let c = send_message(&account(), "a\"\nurl = \"http://evil\"\\");
        assert_eq!(c.lines().filter(|l| l.starts_with("url")).count(), 1);
        assert!(
            c.contains(r#"data-urlencode = "text=a\"\nurl = \"http://evil\"\\""#),
            "{c}"
        );
    }

    #[test]
    fn replies_are_told_apart() {
        let read = |body: &str, code: u16| Reply::read(&format!("{body}\n{STATUS}{code}\n"));
        assert_eq!(read(r#"{"ok":true,"result":7}"#, 200), Reply::Ok(7.into()));
        assert_eq!(read("curl: (6) Could not resolve host", 0), Reply::Offline);
        assert_eq!(Reply::read(""), Reply::Offline);
        assert_eq!(read(r#"{"ok":false}"#, 401), Reply::BadToken);
        assert_eq!(
            read(r#"{"ok":false,"parameters":{"retry_after":9}}"#, 429),
            Reply::Slow(9)
        );
        assert_eq!(
            read(r#"{"description":"Bad Request: chat not found"}"#, 400),
            Reply::NoChat
        );
        assert_eq!(read("<html>", 502), Reply::Offline);
        assert_eq!(
            read(r#"{"description":"odd"}"#, 400),
            Reply::Failed("odd".into())
        );
    }

    #[test]
    fn only_the_code_in_a_private_chat_pairs() {
        let say = |id: i64, kind: &str, text: &str| {
            serde_json::json!({"update_id": id, "message": {
                "chat": {"id": 42, "type": kind}, "from": {"first_name": "Sam"}, "text": text}})
        };
        let v = Value::Array(vec![
            say(7, "private", "/start"),
            say(8, "group", "/start abc"),
        ]);
        assert_eq!(paired(&v, "abc"), (Some(9), None));
        let v = Value::Array(vec![say(9, "private", "/start abc")]);
        assert_eq!(paired(&v, "abc"), (Some(10), Some((42, "Sam".into()))));
    }

    #[test]
    fn the_account_survives_the_keyring() {
        let a = account();
        assert_eq!(Account::from_secret(&a.to_secret()), Some(a.clone()));
        assert_eq!(Account::from_secret("x\n1\nbot\n"), None);
        assert!(!format!("{a:?}").contains("Fake"));
    }

    /// Curl itself reads the quoting: it hands the text to a local server.
    #[test]
    fn curl_reads_the_config_as_meant() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_millis(500)))
                .unwrap();
            let mut all = Vec::new();
            let mut b = [0; 4096];
            while let Ok(n) = s.read(&mut b) {
                all.extend(&b[..n]);
                if n == 0 || all.ends_with(b"%7D") {
                    break;
                }
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 25\r\nConnection: close\r\n\r\n{\"ok\":true,\"result\":true}")
                .unwrap();
            String::from_utf8(all).unwrap()
        });
        let c = send_message(&account(), "say \"hi\"\n@you \\ & 100%")
            .replace(
                "https://api.telegram.org",
                &format!("http://127.0.0.1:{port}"),
            )
            .replace("=https", "=http");
        let mut child = std::process::Command::new("curl")
            .args(["--config", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(c.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let sent = got.join().unwrap();
        // Curl writes a space as + or %20, by its version.
        let sent = sent.replace("%20", "+");
        assert!(
            sent.contains("text=say+%22hi%22%0A%40you+%5C+%26+100%25&"),
            "{sent}"
        );
        let reply = Reply::read(&String::from_utf8(out.stdout).unwrap());
        assert!(
            matches!(reply, Reply::Ok(_) | Reply::Failed(_)),
            "{reply:?}"
        );
    }
}
