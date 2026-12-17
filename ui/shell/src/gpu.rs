//! The GPU path: one instanced quad pipeline for fills and glyphs.
//!
//! Like GPUI's wgpu renderer it batches primitives into instance buffers and
//! samples glyphs from an atlas. Unlike it: the device is made only when the
//! policy asks for it, it is dropped again after a quiet spell, the glyph
//! atlas is one fixed 1 MiB R8 texture that is cleared and refilled when full
//! (GPUI never evicts atlas tiles, gpui-0.3.0 `src/window.rs:4219-4229`), and
//! a frame with no damage is never submitted at all.

use std::sync::Arc;

use scui::Rect;
use scui::scene::{Prim, Scene};
use scui::text::GlyphCache;
use winit::window::Window;

const ATLAS: u32 = 1024;

const SHADER: &str = r#"
struct Globals { size: vec2<f32>, pad: vec2<f32> };
@group(0) @binding(0) var<uniform> g: Globals;
@group(0) @binding(1) var atlas: texture_2d<f32>;
@group(0) @binding(2) var samp: sampler;

struct Quad {
    @location(0) rect: vec4<f32>,
    @location(1) uv: vec4<f32>,
    @location(2) color: vec4<f32>,
    @location(3) clip: vec4<f32>,
};
struct Out {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
    @location(1) color: vec4<f32>,
    @location(2) glyph: f32,
    @location(3) clip: vec4<f32>,
    @location(4) px: vec2<f32>,
};

@vertex
fn vs(@builtin(vertex_index) v: u32, q: Quad) -> Out {
    let corner = vec2<f32>(f32(v & 1u), f32(v >> 1u));
    let p = q.rect.xy + corner * q.rect.zw;
    var o: Out;
    o.pos = vec4<f32>(p.x / g.size.x * 2.0 - 1.0, 1.0 - p.y / g.size.y * 2.0, 0.0, 1.0);
    o.uv = (q.uv.xy + corner * q.uv.zw) / 1024.0;
    o.color = q.color;
    o.glyph = select(0.0, 1.0, q.uv.z > 0.0);
    o.clip = q.clip;
    o.px = p;
    return o;
}

@fragment
fn fs(i: Out) -> @location(0) vec4<f32> {
    if (i.px.x < i.clip.x || i.px.y < i.clip.y || i.px.x >= i.clip.z || i.px.y >= i.clip.w) {
        discard;
    }
    var a = i.color.a;
    if (i.glyph > 0.5) {
        a = a * textureSample(atlas, samp, i.uv).r;
    }
    return vec4<f32>(i.color.rgb, a);
}
"#;

#[repr(C)]
#[derive(Clone, Copy)]
struct Quad {
    rect: [f32; 4],
    uv: [f32; 4],
    color: [f32; 4],
    clip: [f32; 4],
}

impl Quad {
    fn bytes(quads: &[Quad]) -> Vec<u8> {
        let mut out = Vec::with_capacity(quads.len() * 64);
        for q in quads {
            for f in q.rect.iter().chain(&q.uv).chain(&q.color).chain(&q.clip) {
                out.extend_from_slice(&f.to_le_bytes());
            }
        }
        out
    }
}

/// Facts about the adapter, for the policy.
pub struct AdapterFacts {
    pub name: String,
    pub software: bool,
}

pub struct Renderer {
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    config: wgpu::SurfaceConfiguration,
    pipeline: wgpu::RenderPipeline,
    bind: wgpu::BindGroup,
    globals: wgpu::Buffer,
    instances: wgpu::Buffer,
    instance_cap: u64,
    atlas: wgpu::Texture,
    slots: std::collections::HashMap<(char, u16), [u16; 4]>,
    shelf_x: u32,
    shelf_y: u32,
    shelf_h: u32,
    quads: Vec<Quad>,
    pub facts: AdapterFacts,
    pub atlas_resets: u64,
}

fn color(c: u32) -> [f32; 4] {
    let ch = |s: u32| ((c >> s) & 0xff) as f32 / 255.0;
    [ch(16), ch(8), ch(0), ch(24)]
}

impl Renderer {
    /// Makes the device and surface. Errors are plain text for the log.
    pub fn new(window: Arc<Window>, width: u32, height: u32) -> Result<Self, String> {
        let instance =
            wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle().with_env());
        let surface = instance.create_surface(window).map_err(|e| e.to_string())?;
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::LowPower,
            compatible_surface: Some(&surface),
            ..Default::default()
        }))
        .map_err(|e| e.to_string())?;
        let info = adapter.get_info();
        let facts = AdapterFacts {
            name: format!("{} ({:?})", info.name, info.backend),
            software: info.device_type == wgpu::DeviceType::Cpu,
        };
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("scui"),
            required_limits:
                wgpu::Limits::downlevel_webgl2_defaults().using_resolution(adapter.limits()),
            memory_hints: wgpu::MemoryHints::MemoryUsage,
            ..Default::default()
        }))
        .map_err(|e| e.to_string())?;
        let caps = surface.get_capabilities(&adapter);
        // Plain (not sRGB) formats so colours match the CPU path exactly.
        let format = caps
            .formats
            .iter()
            .copied()
            .find(|f| !f.has_srgb_suffix())
            .or_else(|| caps.formats.first().copied())
            .ok_or("surface has no formats")?;
        let mut config = surface
            .get_default_config(&adapter, width.max(1), height.max(1))
            .ok_or("surface does not fit this adapter")?;
        config.format = format;
        config.present_mode = wgpu::PresentMode::Fifo;
        config.desired_maximum_frame_latency = 1;
        surface.configure(&device, &config);

        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("scui"),
            source: wgpu::ShaderSource::Wgsl(SHADER.into()),
        });
        let globals = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("globals"),
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let atlas = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("glyph atlas"),
            size: wgpu::Extent3d {
                width: ATLAS,
                height: ATLAS,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::R8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
            texture_binding_view_dimension: None,
        });
        let view = atlas.create_view(&wgpu::TextureViewDescriptor::default());
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor::default());
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("scui"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("scui"),
            layout: &layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: globals.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&sampler),
                },
            ],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("scui"),
            bind_group_layouts: &[Some(&layout)],
            immediate_size: 0,
        });
        let attrs = wgpu::vertex_attr_array![0 => Float32x4, 1 => Float32x4, 2 => Float32x4, 3 => Float32x4];
        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("scui"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &module,
                entry_point: Some("vs"),
                compilation_options: Default::default(),
                buffers: &[Some(wgpu::VertexBufferLayout {
                    array_stride: 64,
                    step_mode: wgpu::VertexStepMode::Instance,
                    attributes: &attrs,
                })],
            },
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleStrip,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            fragment: Some(wgpu::FragmentState {
                module: &module,
                entry_point: Some("fs"),
                compilation_options: Default::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format,
                    blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
            }),
            multiview_mask: None,
            cache: None,
        });
        let instance_cap = 4096;
        let instances = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("quads"),
            size: instance_cap * 64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        Ok(Self {
            surface,
            device,
            queue,
            config,
            pipeline,
            bind,
            globals,
            instances,
            instance_cap,
            atlas,
            slots: Default::default(),
            shelf_x: 0,
            shelf_y: 0,
            shelf_h: 0,
            quads: Vec::new(),
            facts,
            atlas_resets: 0,
        })
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        self.config.width = width.max(1);
        self.config.height = height.max(1);
        self.surface.configure(&self.device, &self.config);
    }

    /// Places a glyph in the atlas. When full, the atlas is cleared and the
    /// frame starts again, so it never grows past 1 MiB.
    fn slot(&mut self, ch: char, px: u16, glyphs: &mut GlyphCache) -> Option<[u16; 4]> {
        if let Some(s) = self.slots.get(&(ch, px)) {
            return Some(*s);
        }
        let g = glyphs.glyph(ch, px);
        let (w, h) = (g.width as u32, g.height as u32);
        if w == 0 || h == 0 {
            return None;
        }
        if self.shelf_x + w > ATLAS {
            self.shelf_x = 0;
            self.shelf_y += self.shelf_h + 1;
            self.shelf_h = 0;
        }
        if self.shelf_y + h > ATLAS {
            return None; // caller resets the atlas
        }
        let (x, y) = (self.shelf_x, self.shelf_y);
        self.queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.atlas,
                mip_level: 0,
                origin: wgpu::Origin3d { x, y, z: 0 },
                aspect: wgpu::TextureAspect::All,
            },
            &g.coverage,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(w),
                rows_per_image: Some(h),
            },
            wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
        );
        self.shelf_x += w + 1;
        self.shelf_h = self.shelf_h.max(h);
        let s = [x as u16, y as u16, w as u16, h as u16];
        self.slots.insert((ch, px), s);
        Some(s)
    }

    fn reset_atlas(&mut self) {
        self.slots.clear();
        self.shelf_x = 0;
        self.shelf_y = 0;
        self.shelf_h = 0;
        self.atlas_resets += 1;
    }

    fn build(&mut self, scene: &Scene, glyphs: &mut GlyphCache) -> bool {
        self.quads.clear();
        let mut quads = std::mem::take(&mut self.quads);
        let view = Rect::new(0, 0, self.config.width as i32, self.config.height as i32);
        for it in &scene.items {
            let Some(vis) = it.bounds.intersect(&view) else {
                continue;
            };
            let clip = [
                vis.x as f32,
                vis.y as f32,
                vis.right() as f32,
                vis.bottom() as f32,
            ];
            match &it.prim {
                Prim::Fill { color: c } => quads.push(Quad {
                    rect: [vis.x as f32, vis.y as f32, vis.w as f32, vis.h as f32],
                    uv: [0.0; 4],
                    color: color(*c),
                    clip,
                }),
                Prim::Text { text, px, color: c } => {
                    let base_y = it.bounds.y + glyphs.ascent(*px);
                    let mut pen = it.bounds.x as f32;
                    for ch in text.chars() {
                        if pen as i32 >= vis.right() {
                            break;
                        }
                        let g = glyphs.glyph(ch, *px);
                        let (left, bottom, gh, adv) =
                            (g.left, g.bottom, g.height as i32, g.advance);
                        let gx = pen.round() as i32 + left;
                        let gy = base_y - bottom - gh;
                        pen += adv;
                        let Some(s) = self.slot(ch, *px, glyphs) else {
                            if glyphs.glyph(ch, *px).width == 0 {
                                continue;
                            }
                            self.quads = quads;
                            return false;
                        };
                        quads.push(Quad {
                            rect: [gx as f32, gy as f32, f32::from(s[2]), f32::from(s[3])],
                            uv: [
                                f32::from(s[0]),
                                f32::from(s[1]),
                                f32::from(s[2]),
                                f32::from(s[3]),
                            ],
                            color: color(*c),
                            clip,
                        });
                    }
                }
            }
        }
        self.quads = quads;
        true
    }

    /// Draws the whole scene. Returns false if the frame was skipped
    /// (window hidden or surface being rebuilt).
    /// `damage` tells the compositor which parts changed; the texture still
    /// holds the whole frame.
    pub fn render(&mut self, scene: &Scene, glyphs: &mut GlyphCache, damage: &[Rect]) -> bool {
        if !self.build(scene, glyphs) {
            self.reset_atlas();
            if !self.build(scene, glyphs) {
                return false;
            }
        }
        let frame = match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(t)
            | wgpu::CurrentSurfaceTexture::Suboptimal(t) => t,
            wgpu::CurrentSurfaceTexture::Outdated | wgpu::CurrentSurfaceTexture::Lost => {
                self.surface.configure(&self.device, &self.config);
                return false;
            }
            _ => return false,
        };
        let n = self.quads.len() as u64;
        if n > self.instance_cap {
            self.instance_cap = n.next_power_of_two();
            self.instances = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("quads"),
                size: self.instance_cap * 64,
                usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
        }
        let mut g = Vec::with_capacity(16);
        for f in [
            self.config.width as f32,
            self.config.height as f32,
            0.0,
            0.0,
        ] {
            g.extend_from_slice(&f.to_le_bytes());
        }
        self.queue.write_buffer(&self.globals, 0, &g);
        if n > 0 {
            self.queue
                .write_buffer(&self.instances, 0, &Quad::bytes(&self.quads));
        }
        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        let mut enc = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("scui"),
            });
        {
            let mut pass = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("scui"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            pass.set_pipeline(&self.pipeline);
            pass.set_bind_group(0, &self.bind, &[]);
            pass.set_vertex_buffer(0, self.instances.slice(..n.max(1) * 64));
            pass.draw(0..4, 0..n as u32);
        }
        self.queue.submit([enc.finish()]);
        let rects: Vec<wgpu::Rect<u32>> = damage
            .iter()
            .map(|r| wgpu::Rect {
                x: r.x.max(0) as u32,
                y: r.y.max(0) as u32,
                w: r.w.max(0) as u32,
                h: r.h.max(0) as u32,
            })
            .collect();
        self.queue.present_with_damage(frame, &rects);
        true
    }
}
