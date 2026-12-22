# gpui-list

The listbench screen (10,000-row history list) written with GPUI 0.3.0, so
scui can be measured against GPUI on the same work. Comparison only: not
part of the `ui/` workspace, not built by CI, never shipped. GPUI is
Apache-2.0 and is used here as a dependency, unmodified.

```sh
# Linux needs: libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev
#              libvulkan-dev (or Mesa's lavapipe with no GPU)
cargo build --release --manifest-path ui/baseline/gpui-list/Cargo.toml
cargo build --release --manifest-path ui/Cargo.toml -p scui-shell -p uibench
ui/target/release/measure \
  --app gpui=ui/baseline/gpui-list/target/release/gpui-list \
  --app scui=ui/target/release/listbench --trials 3
```
GPUI needs a newer Rust than some setups have (it failed on 1.97; 1.100
works). It needs a working wgpu adapter: with none, its window does not open.
