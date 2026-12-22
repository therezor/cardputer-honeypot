//! Connecting a Telegram bot: its token, then the chat it writes to.

use super::phone::Phone;
use super::{Shared, Wish};
use crate::telegram::{self, Account, Reply};
use gh0st_app::prelude::*;
use std::cell::Cell;
use std::rc::Rc;

const TYPE: u32 = 1;

const ASK_TOKEN: u32 = 1;

/// Asking Telegram who the token's bot is.
struct Check {
    job: Job,
    token: String,
    out: String,
}

pub struct Alerts {
    hive: Shared,
    list: List,
    /// The page a phone sends the token to, until a bot is connected.
    phone: Option<Phone>,
    check: Option<Check>,
    /// The pairing page above ended well.
    paired: Rc<Cell<bool>>,
    /// Disconnect waits for its second press.
    armed: bool,
}

impl Alerts {
    pub fn new(hive: Shared) -> Alerts {
        Alerts {
            hive,
            list: List::new(),
            phone: None,
            check: None,
            paired: Rc::default(),
            armed: false,
        }
    }

    fn connected(&self) -> bool {
        self.hive.engine().account.is_some()
    }

    fn open(&mut self, cx: &mut Cx) {
        let mut phone = Phone::new(self.hive.clone());
        phone.open(cx);
        self.phone = Some(phone);
    }

    fn shut(&mut self, cx: &mut Cx) {
        if let Some(p) = self.phone.take() {
            p.shut(cx);
        }
    }

    fn check(&mut self, token: String, cx: &mut Cx) {
        let config = telegram::get_me(&token);
        let curl = self.hive.engine().env.curl.clone();
        let job = cx.spawn_with_input(&[&curl, "--config", "-"], config.as_bytes());
        cx.busy("Checking the token");
        self.check = Some(Check {
            job,
            token,
            out: String::new(),
        });
    }

    fn ask(cx: &mut Cx, value: &str, error: Option<&str>) {
        let d = Dialog::text("Bot token", "123456789:AAF...")
            .value(value)
            .yes("connect");
        cx.ask(
            ASK_TOKEN,
            match error {
                Some(e) => d.error(e),
                None => d,
            },
        );
    }
}

impl Page for Alerts {
    fn title(&self) -> &str {
        "Telegram"
    }

    fn context(&self) -> Option<&str> {
        Some("Settings")
    }

    fn icon(&self) -> &str {
        "bell"
    }

    fn about(&self) -> &str {
        "Alerts on your phone, from a bot of your own.\n\n1. Send /newbot to @BotFather in Telegram and copy the token.\n2. Scan the code here and paste the token on the page it opens, or press Type.\n\nPasswords are never in an alert."
    }

    fn commands(&self, c: &mut Commands) {
        if !self.connected() {
            c.add(
                Command::action(TYPE, "Type the token")
                    .chip(6, "keyboard", "Type it")
                    .opens(),
            );
        }
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        if id == TYPE {
            Alerts::ask(cx, "", None);
        }
    }

    fn start(&mut self, cx: &mut Cx) {
        if !self.connected() {
            self.open(cx);
        }
    }

    fn stop(&mut self, cx: &mut Cx) {
        self.shut(cx);
    }

    fn uncovered(&mut self, cx: &mut Cx) {
        if !self.paired.get() && self.phone.is_none() && !self.connected() {
            self.open(cx);
        }
    }

    fn ready(&mut self, w: Watch, cx: &mut Cx) {
        let token = self.phone.as_mut().and_then(|p| p.ready(w, cx));
        if let Some(t) = token {
            self.check(t, cx);
        }
    }

    fn timer(&mut self, t: Timer, cx: &mut Cx) {
        if self.phone.as_ref().is_some_and(|p| p.over(t)) {
            cx.back();
        }
    }

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
        let (ASK_TOKEN, Answer::Yes(text)) = (id, a) else {
            return;
        };
        match telegram::find_token(&text) {
            Some(t) => self.check(t, cx),
            None => Alerts::ask(cx, &text, Some("That isn't a bot token")),
        }
    }

    fn job(&mut self, job: Job, e: JobEvent, cx: &mut Cx) {
        let Some(c) = self.check.as_mut().filter(|c| c.job == job) else {
            return;
        };
        match e {
            JobEvent::Line(l) => {
                c.out.push_str(&l);
                c.out.push('\n');
            }
            JobEvent::Done(_) => {
                cx.idle();
                let Some(c) = self.check.take() else { return };
                let bad = |cx: &mut Cx, why: &str| cx.toast_tone(Tone::Critical, why);
                match Reply::read(&c.out) {
                    Reply::Ok(v) => match telegram::bot_name(&v) {
                        Some(bot) => {
                            self.shut(cx);
                            let done = self.paired.clone();
                            cx.push(Pair::new(self.hive.clone(), c.token, bot, done));
                        }
                        None => bad(cx, "Telegram gave a bad answer"),
                    },
                    Reply::BadToken => bad(cx, "Telegram doesn't know this token"),
                    Reply::Offline => bad(cx, "Telegram is out of reach"),
                    _ => bad(cx, "Telegram refused. Try again soon"),
                }
            }
            _ => {}
        }
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        if !self.connected() {
            return;
        }
        let armed = std::mem::take(&mut self.armed);
        match self.list.key(key) {
            Some(Action::Open(0)) => {
                self.hive.wish(Wish::TestAlert);
                cx.toast("Sending a test");
            }
            Some(Action::Open(1)) if armed => {
                self.hive.wish(Wish::Account(None));
                cx.toast("Telegram disconnected");
                cx.back();
            }
            Some(Action::Open(1)) => self.armed = true,
            _ => {}
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        let Some(a) = &e.account else {
            if let Some(p) = &self.phone {
                p.draw(ui);
            }
            return;
        };
        let to = format!("to {}", a.to);
        let waiting = e.outbox.len().to_string();
        let mut rows = vec![
            Row::text("Send a test").note(&to).icon("bell"),
            Row::text("Disconnect").icon("x").danger().armed(self.armed),
        ];
        if !e.outbox.is_empty() {
            rows.push(Row::info("Alerts not sent yet", &waiting).icon("clock"));
        }
        ui.list(&self.list, &rows);
    }
}

/// The bot is known: now the chat. The user opens the bot from a QR code
/// that carries a code only this screen shows, so nobody else can pair.
struct Pair {
    hive: Shared,
    token: String,
    bot: String,
    code: String,
    offset: i64,
    job: Option<(Job, String)>,
    again: Option<Timer>,
    trouble: Option<&'static str>,
    done: Rc<Cell<bool>>,
}

impl Pair {
    fn new(hive: Shared, token: String, bot: String, done: Rc<Cell<bool>>) -> Pair {
        Pair {
            hive,
            token,
            bot,
            code: crate::bytes::hex(&crate::bytes::random::<8>()),
            offset: 0,
            job: None,
            again: None,
            trouble: None,
            done,
        }
    }

    fn link(&self) -> String {
        telegram::start_link(&self.bot, &self.code)
    }

    fn poll(&mut self, cx: &mut Cx) {
        let curl = self.hive.engine().env.curl.clone();
        let config = telegram::get_updates(&self.token, self.offset);
        let job = cx.spawn_with_input(&[&curl, "--config", "-"], config.as_bytes());
        self.job = Some((job, String::new()));
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        gh0st_app::secret::wipe(&mut std::mem::take(&mut self.token).into_bytes());
    }
}

impl Page for Pair {
    fn title(&self) -> &str {
        "Pair"
    }

    fn context(&self) -> Option<&str> {
        Some("Telegram")
    }

    fn icon(&self) -> &str {
        "qr-code"
    }

    fn start(&mut self, cx: &mut Cx) {
        cx.keep_awake(true);
        self.hive.set_qr(Some(self.link()));
        self.poll(cx);
    }

    fn stop(&mut self, cx: &mut Cx) {
        cx.keep_awake(false);
        self.hive.set_qr(None);
    }

    fn timer(&mut self, t: Timer, cx: &mut Cx) {
        if self.again == Some(t) {
            self.again = None;
            self.poll(cx);
        }
    }

    fn job(&mut self, job: Job, e: JobEvent, cx: &mut Cx) {
        let Some((_, out)) = self.job.as_mut().filter(|(j, _)| *j == job) else {
            return;
        };
        match e {
            JobEvent::Line(l) if out.len() < 1 << 20 => {
                out.push_str(&l);
                out.push('\n');
            }
            JobEvent::Done(_) => {
                let reply = Reply::read(out);
                self.job = None;
                let wait = match reply {
                    Reply::Ok(v) => {
                        self.trouble = None;
                        let (next, who) = telegram::paired(&v, &self.code);
                        self.offset = next.unwrap_or(self.offset);
                        if let Some((chat, to)) = who {
                            self.hive.wish(Wish::Account(Some(Account {
                                token: self.token.clone(),
                                chat,
                                bot: self.bot.clone(),
                                to: to.clone(),
                            })));
                            self.hive.wish(Wish::TestAlert);
                            self.done.set(true);
                            cx.toast_tone(Tone::Ok, &format!("Connected to {to}"));
                            return cx.back();
                        }
                        1
                    }
                    Reply::Busy => {
                        self.trouble = Some("Bot is in use");
                        10
                    }
                    Reply::Offline => {
                        self.trouble = Some("No internet");
                        5
                    }
                    Reply::Slow(s) => s,
                    _ => {
                        self.trouble = Some("Refused");
                        10
                    }
                };
                self.again = Some(cx.after(wait * 1000));
            }
            _ => {}
        }
    }

    fn draw(&self, ui: &mut Ui) {
        super::qr(
            ui,
            &self.link(),
            &[
                ("1. Scan this", "to open your bot"),
                ("2. Press Start", self.trouble.unwrap_or("in Telegram")),
            ],
        );
    }
}
