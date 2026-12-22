//! Connecting a Telegram bot: its token, then the chat it writes to.

use super::phone::Phone;
use super::{Shared, Wish};
use crate::telegram::{self, Account, Reply};
use gh0st_app::prelude::*;

const TYPE: u32 = 1;
const PHONE: u32 = 2;
const SKIP: u32 = 3;
const TEST: u32 = 4;

const ASK_TOKEN: u32 = 1;
const ASK_OFF: u32 = 2;

/// Asking Telegram who the token's bot is.
struct Check {
    job: Job,
    token: String,
    out: String,
}

pub struct Alerts {
    hive: Shared,
    list: List,
    scroll: Scroll,
    step: Option<String>,
    check: Option<Check>,
    /// The phone or pairing page above may have ended with a result.
    result: Handoff,
}

/// What a page above hands back when it closes.
pub type Handoff = std::rc::Rc<std::cell::RefCell<Option<Got>>>;

pub enum Got {
    Token(String),
    Paired,
}

impl Alerts {
    pub fn new(hive: Shared) -> Alerts {
        Alerts {
            hive,
            list: List::new(),
            scroll: Scroll::new(),
            step: None,
            check: None,
            result: Handoff::default(),
        }
    }

    pub fn step(hive: Shared, label: &str) -> Alerts {
        Alerts {
            step: Some(label.into()),
            ..Alerts::new(hive)
        }
    }

    fn connected(&self) -> bool {
        self.hive.engine().account.is_some()
    }

    /// Two chips sit on 5 and 7, and Skip takes 7 in the setup.
    fn type_key(&self) -> u8 {
        if self.step.is_some() { 6 } else { 7 }
    }

    fn check(&mut self, token: String, cx: &mut Cx) {
        let config = telegram::get_me(&token);
        let curl = self.hive.engine().env.curl.clone();
        let job = cx.spawn_with_input(&[&curl, "--config", "-"], config.as_bytes());
        cx.busy("Asking Telegram");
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
                None => d.line("From @BotFather. Ctrl+V pastes"),
            },
        );
    }

    fn take(&mut self, cx: &mut Cx) {
        let got = self.result.borrow_mut().take();
        match got {
            Some(Got::Token(t)) => self.check(t, cx),
            Some(Got::Paired) if self.step.is_some() => cx.done(),
            _ => {}
        }
    }
}

impl Page for Alerts {
    fn title(&self) -> &str {
        "Alerts"
    }

    fn icon(&self) -> &str {
        "bell"
    }

    fn context(&self) -> Option<&str> {
        self.step.as_deref()
    }

    fn about(&self) -> &str {
        "Alerts always show on this device. With a Telegram bot of your own they reach your phone too. Passwords are left out of them. The bot's token is kept in your keyring."
    }

    fn commands(&self, c: &mut Commands) {
        if self.connected() {
            let key = if self.step.is_some() { 5 } else { 6 };
            c.add(
                Command::action(TEST, "Send a test")
                    .keys("t")
                    .chip(key, "bell", "Test"),
            );
        } else {
            c.add(
                Command::action(PHONE, "Token from my phone")
                    .keys("p")
                    .chip(5, "smartphone", "Phone")
                    .opens(),
            );
            c.add(
                Command::action(TYPE, "Type the token")
                    .keys("t")
                    .chip(self.type_key(), "keyboard", "Type")
                    .opens(),
            );
        }
        if self.step.is_some() {
            let word = if self.connected() { "Next" } else { "Skip" };
            c.add(
                Command::action(SKIP, word)
                    .keys("s")
                    .chip(7, "arrow-right", word),
            );
        }
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        match id {
            TYPE => Alerts::ask(cx, "", None),
            PHONE => cx.push(Phone::new(self.hive.clone(), self.result.clone())),
            SKIP => cx.done(),
            TEST => {
                self.hive.wish(Wish::TestAlert);
                cx.toast("Test sent. Look at Telegram");
            }
            _ => {}
        }
    }

    fn uncovered(&mut self, cx: &mut Cx) {
        self.take(cx);
    }

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
        match (id, a) {
            (ASK_TOKEN, Answer::Yes(text)) => match telegram::find_token(&text) {
                Some(t) => self.check(t, cx),
                None => Alerts::ask(cx, &text, Some("That isn't a bot token")),
            },
            (ASK_OFF, Answer::Yes(_)) => self.hive.wish(Wish::Account(None)),
            _ => {}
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
                            cx.push(Pair::new(
                                self.hive.clone(),
                                c.token,
                                bot,
                                self.result.clone(),
                            ));
                        }
                        None => bad(cx, "Telegram's answer made no sense"),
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
            if self.step.is_some() && key == Key::Enter {
                return cx.push(Phone::new(self.hive.clone(), self.result.clone()));
            }
            self.scroll.key(key);
            return;
        }
        match self.list.key(key) {
            Some(Action::Open(1)) => self.command(TEST, Step::Run, cx),
            Some(Action::Open(2)) => cx.ask(
                ASK_OFF,
                Dialog::confirm(
                    "Disconnect Telegram?",
                    "Alerts will only show on this device.",
                )
                .yes("disconnect"),
            ),
            _ => {}
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        if let Some(a) = &e.account {
            let bot = format!("@{}", a.bot);
            let waiting = e.outbox.len().to_string();
            let mut rows = vec![
                Row::info("Alerts go to", &a.to)
                    .icon("smartphone")
                    .note(&bot),
                Row::link("Send a test").icon("bell"),
                Row::link("Disconnect").icon("x").danger(),
            ];
            if !e.outbox.is_empty() {
                rows.push(Row::info("Waiting to go out", &waiting).icon("clock"));
            }
            return ui.list(&self.list, &rows);
        }
        ui.heading("Alerts on your phone");
        ui.scroll_text(
            &self.scroll,
            &format!(
                "1. In Telegram, send /newbot to @BotFather\n2. Copy the token it gives you\n3. Press 5 to send it here from your phone, or {} to type it.",
                self.type_key()
            ),
        );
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
    result: Handoff,
}

impl Pair {
    fn new(hive: Shared, token: String, bot: String, result: Handoff) -> Pair {
        Pair {
            hive,
            token,
            bot,
            code: crate::bytes::hex(&crate::bytes::random::<8>()),
            offset: 0,
            job: None,
            again: None,
            trouble: None,
            result,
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
                            *self.result.borrow_mut() = Some(Got::Paired);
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
                ("1. Scan it", "Opens your bot"),
                ("2. Press Start", self.trouble.unwrap_or("Waiting")),
            ],
        );
    }
}
