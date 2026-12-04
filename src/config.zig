//! Compile-time configuration options (overridable via build.zig `-D...` flags).
const build_options = @import("build_options");

pub const turn_lease_seconds: i64 = build_options.turn_lease_seconds;
pub const bridge_heartbeat_seconds: i64 = build_options.bridge_heartbeat_seconds;
pub const bridge_lease_seconds: i64 = build_options.bridge_lease_seconds;
pub const awatch_sock: [:0]const u8 = build_options.awatch_sock;
pub const alock_sock_dir: [:0]const u8 = build_options.alock_sock_dir;
pub const nab_format: u64 = 20775;
pub const content_limit: usize = 128 * 1024 * 1024;
pub const frame_limit: usize = content_limit + 64 * 1024;
