//! rsurl CLI entry point.
//!
//! The actual CLI lives in `src/cli.rs` (pulled in via `#[path]` below). It
//! needs the blocking API, the filesystem, and stdio — present on native
//! targets and WASI, absent on the browser (`wasm32-unknown-unknown`).
//!
//! There the binary compiles to an empty `main`; only the library
//! (`crate::aio`, fetch + WebSocket) is meaningful.

#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
#[path = "../cli.rs"]
mod cli;

#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
fn main() -> std::process::ExitCode {
    let code = cli::main();
    // See `rsurl::close_idle_connections`.
    rsurl::close_idle_connections();
    #[cfg(target_os = "wasi")]
    {
        // Returning `ExitCode` here loses the byte on this target; `exit`
        // carries it through correctly.
        std::process::exit(code.into());
    }
    #[cfg(not(target_os = "wasi"))]
    std::process::ExitCode::from(code)
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
fn main() {}
