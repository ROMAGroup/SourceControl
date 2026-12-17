//! CPU or GPU, and when to switch.
//!
//! GPUI always renders on the GPU: one wgpu context per app, made when the
//! first window opens, and the window fails to open without it
//! (gpui_platform_linux-0.3.0 `src/linux/x11/window.rs:783`). It can tell it
//! got a software device (`is_software_emulated`, gpui-0.3.0
//! `src/gpui.rs:343-353`) but changes nothing when it does.
//!
//! scui starts on the CPU, which opens fastest and uses the least memory,
//! and moves to the GPU only while frames are too slow for the CPU and the
//! machine has a real GPU and room for its driver. It moves back after a
//! quiet spell and drops the GPU device so its memory goes back to the
//! system.

use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Cpu,
    Gpu,
}

/// What the person or a setting asked for (`SCUI_BACKEND`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prefer {
    Auto,
    Cpu,
    Gpu,
}

impl Prefer {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" | "" => Some(Self::Auto),
            "cpu" => Some(Self::Cpu),
            "gpu" => Some(Self::Gpu),
            _ => None,
        }
    }
}

/// What is known about the machine. `None` means not known.
#[derive(Clone, Debug, Default)]
pub struct Machine {
    pub ram_mb: Option<u64>,
    pub on_battery: Option<bool>,
    /// Filled only once the GPU was probed, which happens at the first
    /// promotion, never at startup.
    pub gpu: Option<GpuInfo>,
}

#[derive(Clone, Debug)]
pub struct GpuInfo {
    pub name: String,
    /// A CPU pretending to be a GPU (llvmpipe, lavapipe, WARP, SwiftShader).
    pub software: bool,
}

/// Below this much RAM the GPU stays off unless asked for: a GPU driver
/// costs tens of megabytes on its own (measured in docs/ui/engine.md).
pub const MIN_RAM_FOR_GPU_MB: u64 = 4096;
/// A drawn frame slower than this on the CPU counts as slow. Half of a
/// 60 Hz frame, so input still has room.
pub const SLOW_FRAME: Duration = Duration::from_millis(8);
/// On battery the bar is higher: waking a GPU costs power too.
pub const SLOW_FRAME_BATTERY: Duration = Duration::from_millis(12);
/// How many recent drawn frames are judged, and how many must be slow.
pub const WINDOW: usize = 30;
pub const SLOW_NEEDED: usize = 10;
/// No frame drawn for this long on the GPU: go back to the CPU.
pub const GPU_IDLE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    Stay,
    /// Probe the GPU and move to it if `may_use_gpu` agrees.
    TryGpu,
    ToCpu,
}

/// Where to start. Auto starts on the CPU whatever the machine.
pub fn start(prefer: Prefer) -> Backend {
    match prefer {
        Prefer::Gpu => Backend::Gpu,
        Prefer::Auto | Prefer::Cpu => Backend::Cpu,
    }
}

/// Whether the machine's memory allows auto mode to use a GPU at all.
/// Checked before any GPU device is made, so a refusal costs nothing.
/// Unknown RAM (the shell reads it on Linux only so far) counts as too
/// little: the CPU path is the safe default, and the person can still ask
/// for the GPU with SCUI_BACKEND=gpu.
pub fn ram_allows_gpu(ram_mb: Option<u64>) -> Result<(), &'static str> {
    match ram_mb {
        None => Err("RAM size unknown"),
        Some(r) if r < MIN_RAM_FOR_GPU_MB => Err("less than 4 GB of RAM"),
        Some(_) => Ok(()),
    }
}

/// Whether auto mode may use this GPU, and if not, why.
pub fn may_use_gpu(m: &Machine) -> Result<(), &'static str> {
    match &m.gpu {
        None => Err("no GPU adapter"),
        Some(g) if g.software => {
            Err("the only GPU is software, which is slower than scui's own CPU path")
        }
        Some(_) => ram_allows_gpu(m.ram_mb),
    }
}

/// Watches frame times and says when to switch. Only used in auto mode.
pub struct Governor {
    recent: Vec<Duration>,
    /// Set once the GPU was found unusable: never probe again this run.
    pub gpu_refused: Option<&'static str>,
}

impl Default for Governor {
    fn default() -> Self {
        Self {
            recent: Vec::with_capacity(WINDOW),
            gpu_refused: None,
        }
    }
}

impl Governor {
    /// Call after each drawn frame on the CPU with the time it took.
    pub fn cpu_frame(&mut self, took: Duration, m: &Machine) -> Switch {
        if self.recent.len() == WINDOW {
            self.recent.remove(0);
        }
        self.recent.push(took);
        let bar = if m.on_battery == Some(true) {
            SLOW_FRAME_BATTERY
        } else {
            SLOW_FRAME
        };
        let slow = self.recent.iter().filter(|t| **t > bar).count();
        if self.gpu_refused.is_none() && slow >= SLOW_NEEDED {
            self.recent.clear();
            Switch::TryGpu
        } else {
            Switch::Stay
        }
    }

    /// Call while on the GPU, with the time since the last drawn frame.
    pub fn gpu_idle(&mut self, idle: Duration) -> Switch {
        if idle >= GPU_IDLE {
            Switch::ToCpu
        } else {
            Switch::Stay
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hw() -> Machine {
        Machine {
            ram_mb: Some(16_000),
            on_battery: Some(false),
            gpu: Some(GpuInfo {
                name: "test".into(),
                software: false,
            }),
        }
    }

    #[test]
    fn auto_starts_on_cpu() {
        assert_eq!(start(Prefer::Auto), Backend::Cpu);
        assert_eq!(start(Prefer::Gpu), Backend::Gpu);
        assert_eq!(Prefer::parse("gpu"), Some(Prefer::Gpu));
        assert_eq!(Prefer::parse("vulkan"), None);
    }

    #[test]
    fn fast_frames_never_wake_the_gpu() {
        let mut g = Governor::default();
        for _ in 0..1000 {
            assert_eq!(g.cpu_frame(Duration::from_millis(3), &hw()), Switch::Stay);
        }
    }

    #[test]
    fn sustained_slow_frames_ask_for_the_gpu() {
        let mut g = Governor::default();
        let mut asked = false;
        for _ in 0..SLOW_NEEDED {
            asked |= g.cpu_frame(Duration::from_millis(9), &hw()) == Switch::TryGpu;
        }
        assert!(asked);
        // One slow frame among fast ones is not enough.
        let mut g = Governor::default();
        for i in 0..100 {
            let t = if i % 10 == 0 { 20 } else { 2 };
            assert_eq!(g.cpu_frame(Duration::from_millis(t), &hw()), Switch::Stay);
        }
    }

    #[test]
    fn battery_raises_the_bar() {
        let mut m = hw();
        m.on_battery = Some(true);
        let mut g = Governor::default();
        for _ in 0..100 {
            assert_eq!(g.cpu_frame(Duration::from_millis(10), &m), Switch::Stay);
        }
    }

    #[test]
    fn refused_gpu_is_not_probed_again() {
        let mut g = Governor {
            gpu_refused: Some("software"),
            ..Default::default()
        };
        for _ in 0..100 {
            assert_eq!(g.cpu_frame(Duration::from_millis(50), &hw()), Switch::Stay);
        }
    }

    #[test]
    fn which_gpus_auto_may_use() {
        assert!(may_use_gpu(&hw()).is_ok());
        let mut m = hw();
        m.gpu.as_mut().unwrap().software = true;
        assert!(may_use_gpu(&m).is_err());
        let mut m = hw();
        m.ram_mb = Some(2048);
        assert!(may_use_gpu(&m).is_err());
        let mut m = hw();
        m.ram_mb = None;
        assert_eq!(may_use_gpu(&m), Err("RAM size unknown"));
        assert!(may_use_gpu(&Machine::default()).is_err());
    }

    #[test]
    fn idle_gpu_goes_back() {
        let mut g = Governor::default();
        assert_eq!(g.gpu_idle(Duration::from_secs(1)), Switch::Stay);
        assert_eq!(g.gpu_idle(GPU_IDLE), Switch::ToCpu);
    }
}
