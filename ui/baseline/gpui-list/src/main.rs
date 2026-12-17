//! Baseline app for SourceControl's UI comparison: the same workload as
//! scui's `listbench`, written in GPUI. Mode from BENCH_MODE: `idle`
//! (draw once, then wait until killed), `select` (move the selected row every frame) or `anim` (redraw and scroll every frame for
//! BENCH_SECS seconds, then print frames and exit).
use gpui::{
    App, Bounds, Context, UniformListScrollHandle, Window, WindowBounds, WindowOptions, div,
    prelude::*, px, rgb, size, uniform_list,
};
use gpui_platform::application;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const ROWS: usize = 10_000;

struct ListBench {
    anim: bool,
    select: bool,
    selected: usize,
    frames: u64,
    started: Option<Instant>,
    secs: f64,
    first: bool,
    scroll: UniformListScrollHandle,
}

fn epoch_ms() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64() * 1000.0
}

impl Render for ListBench {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.first {
            self.first = false;
            window.on_next_frame(|_, _| eprintln!("FIRST_FRAME_EPOCH_MS {:.1}", epoch_ms()));
        }
        if self.anim {
            let s = *self.started.get_or_insert_with(Instant::now);
            self.frames += 1;
            if self.select {
                self.selected = self.frames as usize % 30;
            } else {
                self.scroll
                    .scroll_to_item((self.frames as usize * 3) % ROWS, gpui::ScrollStrategy::Top);
            }
            if s.elapsed().as_secs_f64() >= self.secs {
                eprintln!("FRAMES {} SECS {:.3}", self.frames, s.elapsed().as_secs_f64());
                cx.quit();
            }
            window.request_animation_frame();
        }
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(0x1e1f22))
            .text_color(rgb(0xdcdde0))
            .child(
                div()
                    .h(px(36.0))
                    .px_3()
                    .flex()
                    .items_center()
                    .bg(rgb(0x2b2d31))
                    .child("History: main (10,000 commits)"),
            )
            .child(
                uniform_list(
                    "rows",
                    ROWS,
                    cx.processor(|this, range: std::ops::Range<usize>, _window, _cx| {
                        let selected = this.selected;
                        range
                            .map(|ix: usize| {
                                let row = if ix == selected { div().bg(rgb(0x35373c)) } else { div() };
                                row
                                    .id(ix)
                                    .h(px(22.0))
                                    .px_3()
                                    .flex()
                                    .gap_3()
                                    .child(div().flex_none().w(px(80.0)).overflow_hidden().whitespace_nowrap().text_color(rgb(0x8ab4f8)).child(format!("{:08x}", ix * 2654435761 % 0xffff_ffff)))
                                    .child(format!("agent-{}: change {} to the vault index", ix % 97, ix))
                            })
                            .collect()
                    }),
                )
                .track_scroll(&self.scroll)
                .flex_grow(1.0),
            )
    }
}

fn main() {
    let mode = std::env::var("BENCH_MODE").unwrap_or_default();
    let anim = mode == "anim" || mode == "select";
    let select = mode == "select";
    let secs: f64 = std::env::var("BENCH_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(5.0);
    application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1024.0), px(768.0)), cx);
        cx.open_window(
            WindowOptions { window_bounds: Some(WindowBounds::Windowed(bounds)), ..Default::default() },
            move |_, cx| {
                cx.new(|_| ListBench { anim, select, selected: usize::MAX, frames: 0, started: None, secs, first: true, scroll: UniformListScrollHandle::new() })
            },
        )
        .detach();
    });
}
