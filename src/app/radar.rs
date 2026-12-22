//! The picture on the first page: this device in the middle, and a dot for
//! each device that came by. The newer the visit, the closer the dot.

use gh0st_app::gfx::{Canvas, Color, Rect, Theme, color, icon};
use std::cell::RefCell;
use std::f32::consts::TAU;

/// Where the sweep rests, in turns from the top.
const REST: f32 = 0.14;
/// How much of a turn its tail takes.
const TAIL: f32 = 0.34;

const DITHER: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// The disc in the middle, as a part of the radius, and its largest radius:
/// the icon on it doesn't grow.
const HUB: f32 = 0.36;
const HUB_MAX: f32 = 26.0;

fn hub(half: f32) -> f32 {
    (half * HUB).min(HUB_MAX)
}

/// A device on the radar.
pub struct Dot {
    /// 0 to 1, from its key, so it keeps its place.
    pub turn: f32,
    /// 0 is now, 1 a day ago or more.
    pub age: f32,
    pub alarm: bool,
}

#[derive(Clone, Copy, PartialEq)]
struct Look {
    side: i32,
    bg: Color,
    ink: Color,
    /// The sweep's head in turns, or none when nothing is watching.
    sweep: Option<f32>,
}

/// Painted once for each look: a frame copies it.
#[derive(Default)]
pub struct Radar {
    ground: RefCell<Option<(Look, Vec<Color>)>>,
}

impl Radar {
    /// `sweep` is how far the sweep has moved on from where it rests. None
    /// is off: the middle is a play button.
    pub fn draw(
        &self,
        c: &mut Canvas,
        t: &Theme,
        r: Rect,
        ink: Color,
        sweep: Option<f32>,
        dots: &[Dot],
    ) {
        let look = Look {
            side: r.w.min(r.h),
            bg: t.c.bg,
            ink,
            sweep: sweep.map(|turn| (REST + turn).fract()),
        };
        let mut ground = self.ground.borrow_mut();
        if ground.as_ref().is_none_or(|(l, _)| *l != look) {
            *ground = Some((look, paint(look)));
        }
        if let Some((_, px)) = &*ground {
            c.blit565(r.x, r.y, look.side, look.side, look.side as usize, px);
        }

        let half = look.side as f32 / 2.0;
        let (mx, my) = (r.x as f32 + half, r.y as f32 + half);
        // Alarms last, so they lie on top.
        for pass in [false, true] {
            for d in dots.iter().filter(|d| d.alarm == pass) {
                let far = half * (0.47 + 0.42 * d.age.clamp(0.0, 1.0));
                let (s, k) = (d.turn * TAU).sin_cos();
                let (x, y) = (mx + s * far, my - k * far);
                if d.alarm {
                    let halo = color::mix(t.c.bg, t.c.critical, 96);
                    c.circle(x, y, 6.5, halo);
                    c.circle(x, y, 3.5, t.c.critical);
                } else {
                    c.circle(x, y, 2.0, t.c.fg);
                }
            }
        }
        if sweep.is_some() {
            let size = icon::IconSize::Large;
            let at = (look.side - size as i32) / 2;
            icon::draw(c, "shield", size, r.x + at, r.y + at, ink);
        } else {
            c.circle(mx, my, hub(half), t.c.accent);
            let size = icon::IconSize::Medium;
            let at = (look.side - size as i32) / 2;
            // A triangle's weight is on its left.
            icon::draw(c, "play", size, r.x + at + 2, r.y + at, t.c.accent_fg);
        }
    }
}

/// A glow, three rings and the sweep's tail, dithered so they don't band.
fn paint(l: Look) -> Vec<Color> {
    let (n, half) = (l.side, l.side as f32 / 2.0);
    let rim = half - 1.0;
    let [bg, ink] = [l.bg, l.ink].map(|c| color::to_rgb8(c).map(f32::from));
    let mut px = Vec::with_capacity((n * n) as usize);
    for y in 0..n {
        for x in 0..n {
            let (dx, dy) = (x as f32 + 0.5 - half, y as f32 + 0.5 - half);
            let far = (dx * dx + dy * dy).sqrt();
            let inside = (rim + 0.5 - far).clamp(0.0, 1.0);
            let near = (1.0 - far / rim).max(0.0);
            let mut a = near * near * if l.sweep.is_some() { 0.5 } else { 0.2 };
            if let Some(head) = l.sweep {
                let turn = (dx.atan2(-dy) / TAU).rem_euclid(1.0);
                let behind = (head - turn).rem_euclid(1.0);
                let tail = (1.0 - behind / TAIL).max(0.0);
                // The pixels its front edge cuts, by how much it covers.
                let ahead = (1.0 - behind) * TAU * far;
                let tail = tail.max(1.0 - ahead).max(0.0);
                let clear = (far - hub(half)).clamp(0.0, 1.0);
                a += inside * clear * tail * tail * 0.42;
            }
            for (at, strong) in [(hub(half) / rim, 0.2), (0.68, 0.16), (1.0, 0.36)] {
                let line = (1.0 - (far - rim * at).abs()).max(0.0);
                a += line * strong;
            }
            let a = a.min(1.0);
            let d = (f32::from(DITHER[(y & 3) as usize][(x & 3) as usize]) + 0.5) / 16.0;
            let level = |i: usize, top: f32| {
                let v = (bg[i] + (ink[i] - bg[i]) * a) / 255.0 * top;
                ((v + d).floor().min(top) / top * 255.0).round() as u8
            };
            px.push(color::rgb(level(0, 31.0), level(1, 63.0), level(2, 31.0)));
        }
    }
    px
}
