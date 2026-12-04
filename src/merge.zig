//! Pure-Zig line-based 3-way merge replacing `diffy::merge_bytes`.
//! Uses linear-space Myers diff (divide-and-conquer) and diff3 sync-point
//! region merging. Never emits conflict markers; returns `error.Conflict`.
const std = @import("std");

pub const MergeError = error{
    Conflict,
    OutOfMemory,
};

/// Split `data` into lines preserving trailing `\n` on each line.
/// Empty input produces 0 lines; concatenating all returned slices yields `data`.
fn splitLines(allocator: std.mem.Allocator, data: []const u8) ![]const []const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    errdefer lines.deinit(allocator);
    if (data.len == 0) return try lines.toOwnedSlice(allocator);

    var start: usize = 0;
    var i: usize = 0;
    while (i < data.len) : (i += 1) {
        if (data[i] == '\n') {
            try lines.append(allocator, data[start .. i + 1]);
            start = i + 1;
        }
    }
    if (start < data.len) {
        try lines.append(allocator, data[start..]);
    }
    return try lines.toOwnedSlice(allocator);
}

const Snake = struct {
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
};

/// Find the middle snake for Myers O((N+M)D) linear-space diff.
/// Assumes `a.len > 0`, `b.len > 0`, `a[0] != b[0]`, and `a[a.len-1] != b[b.len-1]`.
fn findMiddleSnake(
    a: []const u32,
    b: []const u32,
    vf: []isize,
    vb: []isize,
) Snake {
    const n: isize = @intCast(a.len);
    const m: isize = @intCast(b.len);
    const delta: isize = n - m;
    const odd: bool = (@mod(delta, 2) != 0);
    const max_d: isize = @divTrunc(n + m + 1, 2);
    const off: isize = max_d + 1;

    vf[@intCast(off + 1)] = 0;
    vb[@intCast(off + 1)] = 0;

    var d: isize = 0;
    while (d <= max_d) : (d += 1) {
        // Forward pass
        var k: isize = -d;
        while (k <= d) : (k += 2) {
            var x: isize = undefined;
            if (k == -d or (k != d and vf[@intCast(off + k - 1)] < vf[@intCast(off + k + 1)])) {
                x = vf[@intCast(off + k + 1)];
            } else {
                x = vf[@intCast(off + k - 1)] + 1;
            }
            var y: isize = x - k;
            const x0 = x;
            const y0 = y;
            while (x < n and y < m and a[@intCast(x)] == b[@intCast(y)]) {
                x += 1;
                y += 1;
            }
            vf[@intCast(off + k)] = x;

            if (odd) {
                const c = delta - k;
                if (c >= -(d - 1) and c <= (d - 1)) {
                    if (x + vb[@intCast(off + c)] >= n) {
                        return .{
                            .x0 = @intCast(x0),
                            .y0 = @intCast(y0),
                            .x1 = @intCast(x),
                            .y1 = @intCast(y),
                        };
                    }
                }
            }
        }

        // Backward pass (coordinates measured from end: xr = n - x, yr = m - y)
        var c: isize = -d;
        while (c <= d) : (c += 2) {
            var xr: isize = undefined;
            if (c == -d or (c != d and vb[@intCast(off + c - 1)] < vb[@intCast(off + c + 1)])) {
                xr = vb[@intCast(off + c + 1)];
            } else {
                xr = vb[@intCast(off + c - 1)] + 1;
            }
            var yr: isize = xr - c;
            const xr0 = xr;
            const yr0 = yr;
            while (xr < n and yr < m and a[@intCast(n - 1 - xr)] == b[@intCast(m - 1 - yr)]) {
                xr += 1;
                yr += 1;
            }
            vb[@intCast(off + c)] = xr;

            if (!odd) {
                const fk = delta - c;
                if (fk >= -d and fk <= d) {
                    if (vf[@intCast(off + fk)] + xr >= n) {
                        return .{
                            .x0 = @intCast(n - xr),
                            .y0 = @intCast(m - yr),
                            .x1 = @intCast(n - xr0),
                            .y1 = @intCast(m - yr0),
                        };
                    }
                }
            }
        }
    }

    unreachable;
}

fn myersRec(
    a: []const u32,
    b: []const u32,
    a_off: usize,
    b_off: usize,
    vf: []isize,
    vb: []isize,
    matches: []?usize,
) void {
    var prefix: usize = 0;
    const min_len = @min(a.len, b.len);
    while (prefix < min_len and a[prefix] == b[prefix]) : (prefix += 1) {
        matches[a_off + prefix] = b_off + prefix;
    }

    var a_end = a.len;
    var b_end = b.len;
    while (a_end > prefix and b_end > prefix and a[a_end - 1] == b[b_end - 1]) {
        a_end -= 1;
        b_end -= 1;
        matches[a_off + a_end] = b_off + b_end;
    }

    const sub_a = a[prefix..a_end];
    const sub_b = b[prefix..b_end];
    if (sub_a.len == 0 or sub_b.len == 0) return;

    const snake = findMiddleSnake(sub_a, sub_b, vf, vb);
    const sub_a_off = a_off + prefix;
    const sub_b_off = b_off + prefix;

    var k: usize = 0;
    while (k < snake.x1 - snake.x0) : (k += 1) {
        matches[sub_a_off + snake.x0 + k] = sub_b_off + snake.y0 + k;
    }

    myersRec(sub_a[0..snake.x0], sub_b[0..snake.y0], sub_a_off, sub_b_off, vf, vb, matches);
    myersRec(sub_a[snake.x1..], sub_b[snake.y1..], sub_a_off + snake.x1, sub_b_off + snake.y1, vf, vb, matches);
}

/// Compute mapping from each index in `base` to its matched index in `side` (or null).
fn diffMatches(
    allocator: std.mem.Allocator,
    base: []const u32,
    side: []const u32,
) ![]?usize {
    const matches = try allocator.alloc(?usize, base.len);
    errdefer allocator.free(matches);
    @memset(matches, null);

    if (base.len == 0 or side.len == 0) return matches;

    const max_d = (base.len + side.len + 1) / 2;
    const v_len = 2 * max_d + 4;
    const vf = try allocator.alloc(isize, v_len);
    defer allocator.free(vf);
    const vb = try allocator.alloc(isize, v_len);
    defer allocator.free(vb);

    myersRec(base, side, 0, 0, vf, vb, matches);
    return matches;
}

fn internLines(
    allocator: std.mem.Allocator,
    map: *std.StringHashMapUnmanaged(u32),
    next_id: *u32,
    lines: []const []const u8,
) ![]u32 {
    const ids = try allocator.alloc(u32, lines.len);
    errdefer allocator.free(ids);
    for (lines, 0..) |line, idx| {
        const gop = try map.getOrPut(allocator, line);
        if (!gop.found_existing) {
            gop.value_ptr.* = next_id.*;
            next_id.* += 1;
        }
        ids[idx] = gop.value_ptr.*;
    }
    return ids;
}

fn appendLines(allocator: std.mem.Allocator, out: *std.ArrayList(u8), lines: []const []const u8) !void {
    for (lines) |line| {
        try out.appendSlice(allocator, line);
    }
}

/// Perform a clean line-based 3-way merge of `base`, `ours`, and `theirs`.
/// Returns `error.Conflict` if any conflicting region exists (never emits conflict markers).
pub fn mergeBytes(
    allocator: std.mem.Allocator,
    base: []const u8,
    ours: []const u8,
    theirs: []const u8,
) MergeError![]u8 {
    if (std.mem.eql(u8, ours, theirs)) return try allocator.dupe(u8, ours);
    if (std.mem.eql(u8, base, ours)) return try allocator.dupe(u8, theirs);
    if (std.mem.eql(u8, base, theirs)) return try allocator.dupe(u8, ours);

    const base_lines = try splitLines(allocator, base);
    defer allocator.free(base_lines);
    const ours_lines = try splitLines(allocator, ours);
    defer allocator.free(ours_lines);
    const theirs_lines = try splitLines(allocator, theirs);
    defer allocator.free(theirs_lines);

    var intern: std.StringHashMapUnmanaged(u32) = .empty;
    defer intern.deinit(allocator);
    var next_id: u32 = 0;

    const base_ids = try internLines(allocator, &intern, &next_id, base_lines);
    defer allocator.free(base_ids);
    const ours_ids = try internLines(allocator, &intern, &next_id, ours_lines);
    defer allocator.free(ours_ids);
    const theirs_ids = try internLines(allocator, &intern, &next_id, theirs_lines);
    defer allocator.free(theirs_ids);

    const ours_match = try diffMatches(allocator, base_ids, ours_ids);
    defer allocator.free(ours_match);
    const theirs_match = try diffMatches(allocator, base_ids, theirs_ids);
    defer allocator.free(theirs_match);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var b: usize = 0;
    var o: usize = 0;
    var t: usize = 0;

    while (b < base_lines.len) {
        if (ours_match[b] != null and theirs_match[b] != null and
            ours_match[b].? == o and theirs_match[b].? == t)
        {
            try out.appendSlice(allocator, base_lines[b]);
            b += 1;
            o += 1;
            t += 1;
            continue;
        }

        // Find the next sync point where both `ours` and `theirs` match the same base line.
        var b_end = b;
        while (b_end < base_lines.len) : (b_end += 1) {
            if (ours_match[b_end] != null and theirs_match[b_end] != null) break;
        }

        const o_end = if (b_end < base_lines.len) ours_match[b_end].? else ours_lines.len;
        const t_end = if (b_end < base_lines.len) theirs_match[b_end].? else theirs_lines.len;

        const base_slice = base_ids[b..b_end];
        const ours_slice = ours_ids[o..o_end];
        const theirs_slice = theirs_ids[t..t_end];

        if (std.mem.eql(u32, ours_slice, theirs_slice)) {
            try appendLines(allocator, &out, ours_lines[o..o_end]);
        } else if (std.mem.eql(u32, base_slice, ours_slice)) {
            try appendLines(allocator, &out, theirs_lines[t..t_end]);
        } else if (std.mem.eql(u32, base_slice, theirs_slice)) {
            try appendLines(allocator, &out, ours_lines[o..o_end]);
        } else {
            return error.Conflict;
        }

        b = b_end;
        o = o_end;
        t = t_end;
    }

    // Handle trailing insertions at EOF.
    if (o < ours_lines.len or t < theirs_lines.len) {
        const ours_tail = ours_ids[o..];
        const theirs_tail = theirs_ids[t..];
        if (std.mem.eql(u32, ours_tail, theirs_tail)) {
            try appendLines(allocator, &out, ours_lines[o..]);
        } else if (ours_tail.len == 0) {
            try appendLines(allocator, &out, theirs_lines[t..]);
        } else if (theirs_tail.len == 0) {
            try appendLines(allocator, &out, ours_lines[o..]);
        } else {
            return error.Conflict;
        }
    }

    return try out.toOwnedSlice(allocator);
}

test "clean non-overlapping merge" {
    const base = "alpha\nbeta\ngamma\ndelta\nepsilon\n";
    const ours = "ALPHA\nbeta\ngamma\ndelta\nepsilon\n";
    const theirs = "alpha\nbeta\ngamma\ndelta\nEPSILON\n";
    const merged = try mergeBytes(std.testing.allocator, base, ours, theirs);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("ALPHA\nbeta\ngamma\ndelta\nEPSILON\n", merged);
}

test "non-overlapping with insertion at end" {
    const base = "alpha\nbeta\ngamma\ndelta\nepsilon\n";
    const ours = "ALPHA\nbeta\ngamma\ndelta\nepsilon\n";
    const theirs = "alpha\nbeta\ngamma\ndelta\nEPSILON\nextra\n";
    const merged = try mergeBytes(std.testing.allocator, base, ours, theirs);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("ALPHA\nbeta\ngamma\ndelta\nEPSILON\nextra\n", merged);
}

test "identical changes on both sides merge cleanly" {
    const base = "alpha\nbeta\ngamma\n";
    const both = "ALPHA\nbeta\ngamma\n";
    const merged = try mergeBytes(std.testing.allocator, base, both, both);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings(both, merged);
}

test "identical changes on overlapping region plus disjoint change" {
    const base = "a\nb\nc\nd\ne\n";
    const ours = "A\nb\nc\nd\ne\n";
    const theirs = "A\nb\nc\nd\nE\n";
    const merged = try mergeBytes(std.testing.allocator, base, ours, theirs);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("A\nb\nc\nd\nE\n", merged);
}

test "conflict on same line returns error.Conflict" {
    const base = "alpha\nbeta\ngamma\n";
    const ours = "OURS\nbeta\ngamma\n";
    const theirs = "THEIRS\nbeta\ngamma\n";
    try std.testing.expectError(error.Conflict, mergeBytes(std.testing.allocator, base, ours, theirs));
}

test "conflict on adjacent lines returns error.Conflict" {
    const base = "alpha\nbeta\n";
    const ours = "ALPHA\nbeta\n";
    const theirs = "alpha\nBETA\n";
    try std.testing.expectError(error.Conflict, mergeBytes(std.testing.allocator, base, ours, theirs));
}

test "conflict on different insertions at same point" {
    const base = "alpha\nbeta\n";
    const ours = "alpha\nX\nbeta\n";
    const theirs = "alpha\nY\nbeta\n";
    try std.testing.expectError(error.Conflict, mergeBytes(std.testing.allocator, base, ours, theirs));
}

test "identical insertions at same point merge cleanly" {
    const base = "alpha\nbeta\n";
    const ours = "alpha\nX\nbeta\n";
    const theirs = "alpha\nX\nbeta\n";
    const merged = try mergeBytes(std.testing.allocator, base, ours, theirs);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("alpha\nX\nbeta\n", merged);
}

test "preserves missing trailing newline" {
    const base = "alpha\nbeta\ngamma";
    const ours = "ALPHA\nbeta\ngamma";
    const theirs = "alpha\nbeta\nGAMMA";
    const merged = try mergeBytes(std.testing.allocator, base, ours, theirs);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("ALPHA\nbeta\nGAMMA", merged);
}

test "insertions at top and bottom merge cleanly" {
    const base = "a\nb\nc\n";
    const ours = "top\na\nb\nc\n";
    const theirs = "a\nb\nc\nbottom\n";
    const merged = try mergeBytes(std.testing.allocator, base, ours, theirs);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("top\na\nb\nc\nbottom\n", merged);
}

test "empty base conflicting inserts" {
    try std.testing.expectError(error.Conflict, mergeBytes(std.testing.allocator, "", "a\n", "b\n"));
}

test "empty base identical inserts" {
    const merged = try mergeBytes(std.testing.allocator, "", "a\n", "a\n");
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("a\n", merged);
}

test "deletions on opposite ends" {
    const base = "1\n2\n3\n4\n5\n";
    const ours = "2\n3\n4\n5\n";
    const theirs = "1\n2\n3\n4\n";
    const merged = try mergeBytes(std.testing.allocator, base, ours, theirs);
    defer std.testing.allocator.free(merged);
    try std.testing.expectEqualStrings("2\n3\n4\n", merged);
}
