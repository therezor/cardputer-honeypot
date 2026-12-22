//! Three steps: what to pose as, where alerts go, and go.

use super::disguise::Disguises;
use super::telegram::Alerts;
use super::{Shared, Wish};
use gh0st_app::prelude::*;

pub fn first_run(hive: Shared) -> Steps {
    let (a, b, c) = (hive.clone(), hive.clone(), hive);
    Steps::new("Setup")
        .step(move |label| Disguises::step(a.clone(), label))
        .step(move |label| Alerts::step(b.clone(), label))
        .step(move |label| Ready {
            hive: c.clone(),
            label: label.into(),
        })
}

struct Ready {
    hive: Shared,
    label: String,
}

impl Page for Ready {
    fn title(&self) -> &str {
        "Ready"
    }

    fn icon(&self) -> &str {
        "shield"
    }

    fn context(&self) -> Option<&str> {
        Some(&self.label)
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        if key == Key::Enter {
            self.hive.wish(Wish::Start);
            cx.done();
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        ui.notice(
            "shield",
            Some(Tone::Ok),
            &format!("{} is ready", e.setup.name),
            "It watches behind other apps too. A look is only logged. A login try or a scan alerts you.",
            &[("Enter", "start watching")],
        );
    }
}
