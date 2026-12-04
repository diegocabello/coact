//! Shared C/POSIX and alock header imports plus C-compatible runtime helpers.
const std = @import("std");

pub const c = @import("c_headers");

pub const allocator: std.mem.Allocator = std.heap.c_allocator;

pub fn errnoVal() c_int {
    return std.c._errno().*;
}

pub fn setErrno(val: c_int) void {
    std.c._errno().* = val;
}

pub fn cstrSlice(ptr: ?[*:0]const u8) []const u8 {
    if (ptr) |p| return std.mem.span(p);
    return "";
}

pub fn copyStrZ(dst: []u8, src: []const u8) void {
    if (dst.len == 0) return;
    const n = @min(src.len, dst.len - 1);
    if (n > 0) @memcpy(dst[0..n], src[0..n]);
    dst[n] = 0;
}

pub fn bufPrintZ(buf: []u8, comptime fmt: []const u8, args: anytype) std.fmt.BufPrintError![:0]u8 {
    return std.fmt.bufPrintSentinel(buf, fmt, args, 0);
}

pub fn nowMs() i64 {
    var ts: c.struct_timespec = undefined;
    _ = c.clock_gettime(c.CLOCK_MONOTONIC, &ts);
    return @as(i64, @intCast(ts.tv_sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.tv_nsec)), 1_000_000);
}
