//! Turn lease and file-membership tracking for deferred history recording.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const config = @import("config.zig");

const max_turns = 128;
const max_members = 2048;

const TurnEntry = struct {
    id: [c.TURN_ID_SIZE]u8 = @splat(0),
    seen: i64 = 0,
};

const MemberEntry = struct {
    turn: c_int = 0,
    file: [4096]u8 = @splat(0),
};

var turns: [max_turns]TurnEntry = @splat(.{});
var members: [max_members]MemberEntry = @splat(.{});

fn findTurn(id: [*:0]const u8) c_int {
    if (id[0] == 0) return -1;
    for (&turns, 0..) |*t, i| {
        if (c.strcmp(&t.id, id) == 0) return @intCast(i);
    }
    return -1;
}

fn validTurnChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or
        (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or
        ch == '-' or ch == '_' or ch == ':';
}

pub export fn turn_heartbeat(id: [*:0]const u8) c_int {
    const id_slice = std.mem.span(id);
    if (id_slice.len == 0 or id_slice.len >= c.TURN_ID_SIZE) return -1;
    for (id_slice) |ch| {
        if (!validTurnChar(ch)) return -1;
    }

    var index = findTurn(id);
    if (index < 0) {
        for (&turns, 0..) |*t, i| {
            if (t.id[0] == 0) {
                index = @intCast(i);
                break;
            }
        }
    }
    if (index < 0) return -1;

    const slot = &turns[@intCast(index)];
    rt.copyStrZ(&slot.id, id_slice);
    slot.seen = rt.nowMs();
    return 0;
}

pub export fn turn_prepare(id: [*:0]const u8, file: [*:0]const u8) c_int {
    const index = findTurn(id);
    var available = false;
    if (id[0] != 0 and index < 0) return -1;
    if (std.mem.span(file).len >= members[0].file.len) return -1;

    for (&members) |*m| {
        if (m.file[0] == 0) {
            available = true;
        } else if (m.turn == index and c.strcmp(&m.file, file) == 0) {
            return 0;
        }
    }

    if (id[0] != 0 and !available) return -1;
    // Flush before admitting a different turn or an ordinary lock holder.
    // This also recovers snapshots left by a previous daemon incarnation.
    return c.history_flush(file);
}

pub export fn turn_join(id: [*:0]const u8, file: [*:0]const u8) void {
    const index = findTurn(id);
    if (index < 0) return;

    for (&members) |*m| {
        if (m.file[0] != 0 and m.turn == index and c.strcmp(&m.file, file) == 0) return;
    }

    const file_slice = std.mem.span(file);
    for (&members) |*m| {
        if (m.file[0] == 0) {
            m.turn = index;
            rt.copyStrZ(&m.file, file_slice);
            return;
        }
    }
}

pub export fn turn_defer(id: [*:0]const u8, file: [*:0]const u8) c_int {
    const index = findTurn(id);
    var count: c_int = 0;
    var own = false;
    for (&members) |*m| {
        if (m.file[0] != 0 and c.strcmp(&m.file, file) == 0) {
            count += 1;
            if (m.turn == index) own = true;
        }
    }
    return if (index >= 0 and own and count == 1) 1 else 0;
}

pub export fn turn_end(id: [*:0]const u8) c_int {
    const index = findTurn(id);
    var failed = false;
    if (index < 0) return 0;

    for (&members) |*m| {
        if (m.file[0] != 0 and m.turn == index) {
            if (c.history_flush(&m.file) != 0) {
                failed = true;
            } else {
                m.file[0] = 0;
            }
        }
    }

    // Keep failed memberships for retry; another turn cannot bypass the flush.
    if (!failed) turns[@intCast(index)].id[0] = 0;
    return if (failed) -1 else 0;
}

pub export fn turn_expire(release: ?*const fn ([*:0]const u8) callconv(.c) void) void {
    const now = rt.nowMs();
    const lease: i64 = config.turn_lease_seconds * 1000;
    for (&turns) |*t| {
        if (t.id[0] != 0 and now - t.seen > lease) {
            var id: [c.TURN_ID_SIZE]u8 = @splat(0);
            rt.copyStrZ(&id, std.mem.sliceTo(&t.id, 0));
            const id_ptr: [*:0]const u8 = @ptrCast(&id);
            if (release) |cb| cb(id_ptr);
            // Retry failed recording once per lease.
            if (turn_end(id_ptr) != 0) t.seen = now;
        }
    }
}

pub export fn turns_active() c_int {
    for (&turns) |*t| {
        if (t.id[0] != 0) return 1;
    }
    return 0;
}
