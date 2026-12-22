//! `listbench`: a window showing a 10,000-row history list, drawn by scui.
//!
//! It is both the prototype shell and the benchmark. The same workload is
//! built with GPUI in `ui/baseline/gpui-list`, so the two can be measured
//! side by side by `measure` (`ui/bench`).
//!
//! Environment:
//! - `SCUI_BACKEND` = `auto` (default), `cpu` or `gpu`.
//! - `SCUI_REDUCED_MOTION=1` skips animations.
//! - `BENCH_MODE` = `idle` (default), `anim` (scroll every frame) or
//!   `select` (move the selection every frame); `BENCH_SECS` ends the run.
//!
//! On exit it prints `FRAMES`, the backend and the glyph cache size.

#![forbid(unsafe_code)]

#[cfg(feature = "gpu")]
mod gpu;

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scui::damage::{self, Damage};
use scui::list::{ListModel, Wheel};
use scui::policy::{self, Backend, Governor, Machine, Prefer, Switch};
use scui::raster::Canvas;
use scui::scene::Scene;
use scui::sched::{Scheduler, Wake};
use scui::text::{self, GlyphCache};
use winit::application::ApplicationHandler;
use winit::event::{ElementState, KeyEvent, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{Key, NamedKey};
use winit::window::{Window, WindowId};

const ROWS: usize = 10_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Idle,
    Anim,
    Select,
}

struct Cpu {
    _context: softbuffer::Context<Arc<Window>>,
    surface: softbuffer::Surface<Arc<Window>, Arc<Window>>,
}

struct App {
    prefer: Prefer,
    backend: Backend,
    governor: Governor,
    machine: Machine,
    mode: Mode,
    secs: Option<Duration>,
    started: Instant,
    window: Option<Arc<Window>>,
    cpu: Option<Cpu>,
    #[cfg(feature = "gpu")]
    gpu: Option<gpu::Renderer>,
    last_gpu_frame: Instant,
    model: ListModel,
    prev: Option<Scene>,
    canvas: Canvas,
    glyphs: GlyphCache,
    sched: Scheduler,
    frames: u64,
    presents: u64,
    skipped: u64,
    first_shown: bool,
    full_next: bool,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// What the policy needs to know, read once at start. The GPU is filled in
/// only if the policy ever probes it.
fn machine() -> Machine {
    let ram_mb = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("MemTotal:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|kb| kb.parse::<u64>().ok())
            .map(|kb| kb / 1024)
    });
    let on_battery = std::fs::read_dir("/sys/class/power_supply")
        .ok()
        .map(|dir| {
            dir.flatten().any(|e| {
                let p = e.path();
                let kind = std::fs::read_to_string(p.join("type")).unwrap_or_default();
                let status = std::fs::read_to_string(p.join("status")).unwrap_or_default();
                kind.trim() == "Battery" && status.trim() == "Discharging"
            })
        });
    Machine {
        ram_mb,
        on_battery,
        gpu: None,
    }
}

impl App {
    fn new() -> Result<Self, String> {
        let prefer = match env("SCUI_BACKEND") {
            Some(v) => Prefer::parse(&v)
                .ok_or_else(|| format!("SCUI_BACKEND must be auto, cpu or gpu, not {v:?}"))?,
            None => Prefer::Auto,
        };
        let mode = match env("BENCH_MODE").as_deref() {
            None | Some("idle") => Mode::Idle,
            Some("anim") => Mode::Anim,
            Some("select") => Mode::Select,
            Some(v) => {
                return Err(format!(
                    "BENCH_MODE must be idle, anim or select, not {v:?}"
                ));
            }
        };
        let secs = env("BENCH_SECS")
            .map(|s| s.parse::<f64>().map_err(|e| format!("BENCH_SECS: {e}")))
            .transpose()?
            .map(Duration::from_secs_f64);
        let font = text::find_font().ok_or("no font found: set SCUI_FONT to a .ttf file")?;
        let glyphs =
            GlyphCache::open(&font, text::DEFAULT_BUDGET_BYTES).map_err(|e| e.to_string())?;
        let reduced = env("SCUI_REDUCED_MOTION").is_some_and(|v| v != "0");
        let model = ListModel::new(ROWS);
        Ok(Self {
            prefer,
            backend: policy::start(prefer),
            governor: Governor::default(),
            machine: machine(),
            mode,
            secs,
            started: Instant::now(),
            window: None,
            cpu: None,
            #[cfg(feature = "gpu")]
            gpu: None,
            last_gpu_frame: Instant::now(),
            model,
            prev: None,
            canvas: Canvas::new(1, 1),
            glyphs,
            sched: Scheduler::new(reduced),
            frames: 0,
            presents: 0,
            skipped: 0,
            first_shown: false,
            full_next: true,
        })
    }

    fn size(&self) -> (u32, u32) {
        self.window.as_ref().map_or((1, 1), |w| {
            let s = w.inner_size();
            (s.width.max(1), s.height.max(1))
        })
    }

    /// Moves to the GPU if it can be made, and in auto mode only if the
    /// policy accepts the adapter. Returns why not otherwise.
    #[cfg(feature = "gpu")]
    fn use_gpu(&mut self) -> Result<(), String> {
        let window = self.window.clone().ok_or("no window")?;
        if self.prefer == Prefer::Auto {
            // Memory first: no point making a GPU device only to refuse it.
            policy::ram_allows_gpu(self.machine.ram_mb).map_err(str::to_string)?;
        }
        let (w, h) = self.size();
        let r = gpu::Renderer::new(window, w, h)?;
        self.machine.gpu = Some(policy::GpuInfo {
            name: r.facts.name.clone(),
            software: r.facts.software,
        });
        if self.prefer == Prefer::Auto {
            policy::may_use_gpu(&self.machine).map_err(str::to_string)?;
        }
        eprintln!("scui: drawing on the GPU: {}", r.facts.name);
        self.gpu = Some(r);
        self.backend = Backend::Gpu;
        self.last_gpu_frame = Instant::now();
        Ok(())
    }

    #[cfg(not(feature = "gpu"))]
    fn use_gpu(&mut self) -> Result<(), String> {
        Err("built without the gpu feature".into())
    }

    fn use_cpu(&mut self) {
        #[cfg(feature = "gpu")]
        {
            self.gpu = None; // drops the device, its atlas and buffers
        }
        self.backend = Backend::Cpu;
        self.full_next = true;
        eprintln!("scui: drawing on the CPU");
    }

    fn bench_step(&mut self) {
        match self.mode {
            Mode::Idle => {}
            Mode::Anim => self.model.scroll = ((self.frames * 3) % ROWS as u64) as i64,
            Mode::Select => self.model.selected = Some((self.frames % 30) as usize),
        }
    }

    fn draw(&mut self) {
        let (w, h) = self.size();
        if self.canvas.width != w as i32 || self.canvas.height != h as i32 {
            self.canvas = Canvas::new(w as i32, h as i32);
            self.full_next = true;
        }
        self.bench_step();
        let next = self.model.build(w as i32, h as i32);
        let damage = match (&self.prev, self.full_next) {
            (Some(prev), false) => damage::diff(prev, &next, self.canvas.bounds()),
            _ => Damage::Full,
        };
        self.frames += 1;
        if matches!(damage, Damage::None) {
            // Nothing visible changed: no paint, no present, no GPU work.
            self.skipped += 1;
            self.prev = Some(next);
            return;
        }
        let drew = match self.backend {
            Backend::Cpu => {
                let t = Instant::now();
                let ok = self.present_cpu(&next, &damage);
                if ok
                    && self.prefer == Prefer::Auto
                    && self.governor.cpu_frame(t.elapsed(), &self.machine) == Switch::TryGpu
                    && let Err(why) = self.use_gpu()
                {
                    eprintln!("scui: staying on the CPU: {why}");
                    self.governor.gpu_refused = Some("refused");
                    #[cfg(feature = "gpu")]
                    {
                        self.gpu = None;
                    }
                    self.backend = Backend::Cpu;
                }
                ok
            }
            Backend::Gpu => {
                #[cfg(feature = "gpu")]
                {
                    self.last_gpu_frame = Instant::now();
                    let rects = match &damage {
                        Damage::Rects(r) => r.clone(),
                        _ => Vec::new(), // empty means the whole surface
                    };
                    self.gpu
                        .as_mut()
                        .is_some_and(|g| g.render(&next, &mut self.glyphs, &rects))
                }
                #[cfg(not(feature = "gpu"))]
                false
            }
        };
        if drew {
            self.presents += 1;
            self.full_next = false;
            if !self.first_shown {
                self.first_shown = true;
                let ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis());
                println!("FIRST_FRAME_EPOCH_MS {ms}");
            }
        }
        self.prev = Some(next);
    }

    fn present_cpu(&mut self, scene: &Scene, damage: &Damage) -> bool {
        let rects = self.canvas.paint(scene, damage, &mut self.glyphs);
        let Some(cpu) = self.cpu.as_mut() else {
            return false;
        };
        let (w, h) = (self.canvas.width as u32, self.canvas.height as u32);
        let (Some(nw), Some(nh)) = (NonZeroU32::new(w), NonZeroU32::new(h)) else {
            return false;
        };
        if cpu.surface.resize(nw, nh).is_err() {
            return false;
        }
        let Ok(mut buf) = cpu.surface.buffer_mut() else {
            return false;
        };
        // A buffer that does not hold the last frame gets every pixel.
        if buf.age() != 1 || matches!(damage, Damage::Full) {
            buf.copy_from_slice(&self.canvas.pixels);
            return buf.present().is_ok();
        }
        let mut sb = Vec::with_capacity(rects.len());
        for r in &rects {
            let Some(r) = r.intersect(&self.canvas.bounds()) else {
                continue;
            };
            for y in r.y..r.bottom() {
                let a = (y * self.canvas.width + r.x) as usize;
                let b = a + r.w as usize;
                buf[a..b].copy_from_slice(&self.canvas.pixels[a..b]);
            }
            if let (Some(rw), Some(rh)) = (NonZeroU32::new(r.w as u32), NonZeroU32::new(r.h as u32))
            {
                sb.push(softbuffer::Rect {
                    x: r.x as u32,
                    y: r.y as u32,
                    width: rw,
                    height: rh,
                });
            }
        }
        buf.present_with_damage(&sb).is_ok()
    }

    fn finish(&self, event_loop: &ActiveEventLoop) {
        let secs = self.started.elapsed().as_secs_f64();
        println!(
            "FRAMES {} PRESENTS {} SKIPPED {} SECS {secs:.3} BACKEND {:?} GLYPH_BYTES {}",
            self.frames,
            self.presents,
            self.skipped,
            self.backend,
            self.glyphs.bytes()
        );
        event_loop.exit();
    }
}

impl ApplicationHandler for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.window.is_some() {
            return;
        }
        let attrs = Window::default_attributes()
            .with_title("SourceControl history (scui)")
            .with_inner_size(winit::dpi::PhysicalSize::new(1024, 768));
        let window = match event_loop.create_window(attrs) {
            Ok(w) => Arc::new(w),
            Err(e) => {
                eprintln!("scui: no window: {e}");
                event_loop.exit();
                return;
            }
        };
        self.window = Some(window.clone());
        if self.backend == Backend::Gpu
            && let Err(why) = self.use_gpu()
        {
            eprintln!("scui: GPU unavailable ({why}); using the CPU");
            self.backend = Backend::Cpu;
        }
        match softbuffer::Context::new(window.clone())
            .and_then(|c| softbuffer::Surface::new(&c, window.clone()).map(|s| (c, s)))
        {
            Ok((c, s)) => {
                self.cpu = Some(Cpu {
                    _context: c,
                    surface: s,
                })
            }
            Err(e) if self.backend == Backend::Cpu => {
                eprintln!("scui: no CPU surface: {e}");
                event_loop.exit();
                return;
            }
            Err(e) => eprintln!("scui: no CPU surface, GPU only: {e}"),
        }
        if self.mode != Mode::Idle
            && let Some(s) = self.secs
        {
            self.sched.animate(self.started + s);
        }
        self.sched.invalidate();
        window.request_redraw();
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => self.finish(event_loop),
            WindowEvent::Resized(size) => {
                #[cfg(feature = "gpu")]
                if let Some(g) = self.gpu.as_mut() {
                    g.resize(size.width, size.height);
                }
                let _ = size;
                self.full_next = true;
                self.sched.invalidate();
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                self.full_next = true;
                self.sched.invalidate();
            }
            WindowEvent::Occluded(hidden) => self.sched.set_visible(!hidden),
            WindowEvent::MouseWheel { delta, .. } => {
                let wheel = match delta {
                    MouseScrollDelta::LineDelta(_, y) => Wheel::Lines(y),
                    MouseScrollDelta::PixelDelta(p) => Wheel::Pixels(p.y),
                };
                if self.model.wheel(wheel, self.canvas.height) {
                    self.sched.invalidate();
                }
            }
            WindowEvent::KeyboardInput {
                event:
                    KeyEvent {
                        logical_key,
                        state: ElementState::Pressed,
                        ..
                    },
                ..
            } => {
                let sel = self.model.selected.unwrap_or(0);
                self.model.selected = Some(match logical_key {
                    Key::Named(NamedKey::ArrowDown) => (sel + 1).min(ROWS - 1),
                    Key::Named(NamedKey::ArrowUp) => sel.saturating_sub(1),
                    _ => return,
                });
                self.sched.invalidate();
            }
            WindowEvent::RedrawRequested => {
                let now = Instant::now();
                self.draw();
                self.sched.drew(now);
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let now = Instant::now();
        let end = self.secs.map(|s| self.started + s);
        if end.is_some_and(|e| now >= e) {
            self.finish(event_loop);
            return;
        }
        // On the GPU with nothing drawn for a while: give the memory back.
        let mut deadline = end;
        if self.backend == Backend::Gpu && self.prefer == Prefer::Auto {
            if self.governor.gpu_idle(now - self.last_gpu_frame) == Switch::ToCpu {
                self.use_cpu();
                self.sched.invalidate();
            } else {
                let at = self.last_gpu_frame + policy::GPU_IDLE;
                deadline = Some(deadline.map_or(at, |d| d.min(at)));
            }
        }
        if self.sched.should_draw(now) {
            if let Some(w) = &self.window {
                w.request_redraw();
            }
            event_loop.set_control_flow(ControlFlow::Wait);
            return;
        }
        let wake = match self.sched.next_wake(now) {
            Wake::Never => deadline,
            Wake::At(t) => Some(deadline.map_or(t, |d| d.min(t))),
        };
        event_loop.set_control_flow(wake.map_or(ControlFlow::Wait, ControlFlow::WaitUntil));
    }
}

fn main() {
    let mut app = match App::new() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("listbench: {e}");
            std::process::exit(2);
        }
    };
    let event_loop = match EventLoop::new() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listbench: no display: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = event_loop.run_app(&mut app) {
        eprintln!("listbench: {e}");
        std::process::exit(1);
    }
}
