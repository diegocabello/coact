//! Content hashing (BLAKE3-256) and NAB state-directory key derivation.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;

const hex_chars = "0123456789abcdef";

/// Compute lowercase 64-character hex BLAKE3-256 digest + NUL byte into `out[0..65]`.
/// Used for state paths and the account protocol's blake3 field.
pub export fn alock_content_hash(content: ?*const anyopaque, size: usize, out: [*c]u8) void {
    if (out == null) return;
    var hasher = std.crypto.hash.Blake3.init(.{});
    if (size > 0) {
        if (content) |ptr| {
            const bytes: [*]const u8 = @ptrCast(ptr);
            hasher.update(bytes[0..size]);
        }
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    for (digest, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    out[64] = 0;
}

/// Derive the 64-character hex BLAKE3-256 key for a file path + NUL byte into `out[0..65]`.
pub export fn alock_nab_key(file: [*c]const u8, out: [*c]u8) void {
    if (file == null) {
        alock_content_hash(null, 0, out);
        return;
    }
    alock_content_hash(file, c.strlen(file), out);
}
