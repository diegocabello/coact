//! Executable entry module for alock (pure Zig + libdtob + embedded nab).
const std = @import("std");
pub const lib = @import("lib.zig");

comptime {
    _ = lib;
}

pub fn main(init: std.process.Init.Minimal) u8 {
    const argv = init.args.vector;
    const code = lib.main_mod.cliMain(@intCast(argv.len), @ptrCast(@constCast(argv.ptr)));
    return @intCast(@as(u32, @bitCast(code)) & 0xff);
}
