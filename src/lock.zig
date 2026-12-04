//! Lock table management: byte_start + length, offset arithmetic, and TTL expiry.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;

fn offFromSize(n: usize) c.off_t {
    return @intCast(@as(isize, @bitCast(n)));
}

fn addLineDelta(line: u32, delta: isize) u32 {
    const shifted: isize = @as(isize, line) +% delta;
    return @truncate(@as(usize, @bitCast(shifted)));
}

/// Check if two byte ranges overlap.
/// Empty files and insertion points still need mutual exclusion.
fn rangesOverlap(a_start: c.off_t, a_len: usize, b_start: c.off_t, b_len: usize) bool {
    if (a_len == 0 and b_len == 0) return a_start == b_start;
    if (a_len == 0) return a_start >= b_start and a_start <= b_start +% offFromSize(b_len);
    if (b_len == 0) return b_start >= a_start and b_start <= a_start +% offFromSize(a_len);
    const a_end = a_start +% offFromSize(a_len);
    const b_end = b_start +% offFromSize(b_len);
    return a_start < b_end and b_start < a_end;
}

const OFF_MAX: c.off_t = std.math.maxInt(c.off_t);

/// Last byte position a lock covers; to-EOF locks reach everything after start.
fn lockEnd(l: *const c.Lock) c.off_t {
    if (l.to_eof != 0) return OFF_MAX;
    return l.byte_start +| offFromSize(l.length);
}

/// Closed intervals [a_s, a_e] and [b_s, b_e] share at least a boundary point.
/// This is the "locks never intersect" rule: two agents' locks need a byte
/// between them.
fn closedTouch(a_s: c.off_t, a_e: c.off_t, b_s: c.off_t, b_e: c.off_t) bool {
    return a_s <= b_e and b_s <= a_e;
}

fn clampLease(seconds: c_int) c_int {
    if (seconds <= 0) return 0;
    return @min(seconds, c.LOCK_MAX_LEASE);
}

/// Does a request for [start, start + length] (or to EOF) clash with lock l?
/// Strict locks, and strict requests, use the closed-interval rule; legacy
/// line locks keep their original half-open overlap test among themselves.
fn conflicts(l: *const c.Lock, start: c.off_t, length: usize, to_eof: bool, strict_request: bool) bool {
    if (strict_request or l.strict != 0) {
        const end: c.off_t = if (to_eof) OFF_MAX else start +| offFromSize(length);
        return closedTouch(start, end, l.byte_start, lockEnd(l));
    }
    return rangesOverlap(start, length, l.byte_start, l.length);
}

pub export fn locktable_init(lt: *c.LockTable) void {
    lt.* = std.mem.zeroes(c.LockTable);
    lt.next_id = 1;
}

pub export fn lock_matches_file(l: *const c.Lock, file: [*:0]const u8) c_int {
    if (c.strcmp(&l.file, file) == 0) return 1;
    if (l.ino > 0) {
        var st: c.struct_stat = undefined;
        if (c.stat(file, &st) == 0 and st.st_ino > 0) {
            return if (l.dev == st.st_dev and l.ino == st.st_ino) 1 else 0;
        }
    }
    return 0;
}

pub export fn lines_to_bytes(
    file: [*:0]const u8,
    line_start: u32,
    line_end: u32,
    byte_start: *c.off_t,
    length: *usize,
) c_int {
    if (line_start == 0 or line_end == 0 or line_end < line_start) return -1;
    const f = @as(?*c.FILE, c.fopen(file, "r")) orelse return -1;
    defer _ = c.fclose(f);

    var line: u32 = 1;
    var offset: c.off_t = 0;
    var start: c.off_t = -1;
    var end: c.off_t = 0;
    var last_c: c_int = -1;

    while (true) {
        const ch = c.fgetc(f);
        if (ch == c.EOF) break;
        if (line == line_start and start < 0) {
            start = offset;
        }
        if (ch == '\n') {
            if (line == line_end) {
                end = offset + 1;
                last_c = ch;
                break;
            }
            line +%= 1;
        }
        offset += 1;
        last_c = ch;
    }

    if (start < 0) {
        var valid_insert = false;
        if (offset == 0 and line_start == 1) {
            valid_insert = true;
        } else if (offset > 0 and last_c == '\n' and line_start == line) {
            valid_insert = true;
        } else if (offset > 0 and last_c != '\n' and @as(u64, line_start) == @as(u64, line) + 1) {
            valid_insert = true;
        }

        if (!valid_insert) return -1;
        start = offset;
    }

    if (end == 0) end = offset;

    byte_start.* = start;
    length.* = @intCast(end - start);
    return 0;
}

pub export fn lock_blocker(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
    start: c.off_t,
    length: usize,
) ?*c.Lock {
    for (&lt.entries) |*l| {
        if (l.active != 0 and
            lock_matches_file(l, file) != 0 and
            c.strcmp(&l.agent, agent) != 0 and
            conflicts(l, start, length, false, false))
        {
            return l;
        }
    }
    return null;
}

pub export fn lock_acquire(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
    byte_start: c.off_t,
    length: usize,
    line_start: u32,
    line_end: u32,
) c_int {
    if (lt.count >= c.MAX_LOCKS) return -1;

    // Check for overlapping locks from other agents.
    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        if (lock_matches_file(l, file) == 0) continue;
        if (c.strcmp(&l.agent, agent) == 0) continue;
        if (conflicts(l, byte_start, length, false, false)) return -1;
    }

    var slot: ?*c.Lock = null;
    for (&lt.entries) |*l| {
        if (l.active == 0) {
            slot = l;
            break;
        }
    }
    const l = slot orelse return -1;

    l.id = lt.next_id;
    lt.next_id += 1;

    const agent_slice = std.mem.span(agent);
    rt.copyStrZ(&l.agent, agent_slice);
    rt.copyStrZ(&l.display_agent, agent_slice);
    rt.copyStrZ(&l.file, std.mem.span(file));

    var st: c.struct_stat = undefined;
    if (c.stat(file, &st) == 0) {
        l.dev = st.st_dev;
        l.ino = st.st_ino;
    } else {
        l.dev = 0;
        l.ino = 0;
    }

    l.byte_start = byte_start;
    l.length = length;
    l.line_start = line_start;
    l.line_end = line_end;
    l.active = 1;
    l.acquired_at = c.time(null);
    l.ttl_seconds = c.DEFAULT_TTL;
    l.strict = 0;
    l.to_eof = 0;
    l.lease_seconds = 0;
    l.last_activity = l.acquired_at;
    lt.count += 1;

    return l.id;
}

/// Like lines_to_bytes, but the last line's newline stays out of the lock.
pub export fn lines_to_lock_bytes(
    file: [*:0]const u8,
    line_start: u32,
    line_end: u32,
    byte_start: *c.off_t,
    length: *usize,
) c_int {
    if (lines_to_bytes(file, line_start, line_end, byte_start, length) != 0) return -1;
    if (length.* == 0) return 0;
    const f = @as(?*c.FILE, c.fopen(file, "r")) orelse return -1;
    defer _ = c.fclose(f);
    if (c.fseeko(f, byte_start.* +% offFromSize(length.*) -% 1, c.SEEK_SET) != 0) return -1;
    if (c.fgetc(f) == '\n') length.* -= 1;
    return 0;
}

fn sameAgent(l: *const c.Lock, agent: [*:0]const u8) bool {
    return c.strcmp(&l.agent, agent) == 0;
}

pub export fn lock_request(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
    kind: c_int,
    a: u64,
    b: u64,
    lease_seconds: c_int,
    out_id: *c_int,
    out_blocker: *c_int,
) c_int {
    out_id.* = -1;
    out_blocker.* = -1;

    var start: c.off_t = 0;
    var length: usize = 0;
    var to_eof = false;
    switch (kind) {
        c.LOCK_REQ_BYTES => {
            if (a > @as(u64, @intCast(OFF_MAX)) or b > @as(u64, @intCast(OFF_MAX)) or a +| b > @as(u64, @intCast(OFF_MAX)))
                return c.LOCK_ERR_RANGE;
            start = @intCast(a);
            length = @intCast(b);
        },
        c.LOCK_REQ_LINES => {
            if (a > std.math.maxInt(u32) or b > std.math.maxInt(u32)) return c.LOCK_ERR_RANGE;
            if (lines_to_lock_bytes(file, @intCast(a), @intCast(b), &start, &length) != 0)
                return c.LOCK_ERR_RANGE;
        },
        c.LOCK_REQ_TO_EOF => {
            if (a > @as(u64, @intCast(OFF_MAX))) return c.LOCK_ERR_RANGE;
            start = @intCast(a);
            to_eof = true;
        },
        else => return c.LOCK_ERR_RANGE,
    }

    // Another agent's lock may not touch the range, boundaries included.
    for (&lt.entries) |*l| {
        if (l.active == 0 or lock_matches_file(l, file) == 0 or sameAgent(l, agent)) continue;
        if (conflicts(l, start, length, to_eof, true)) {
            out_blocker.* = l.id;
            return c.LOCK_ERR_CONFLICT;
        }
    }

    // Coalesce with the agent's own strict locks that touch or overlap, to a
    // fixpoint: a request can bridge two locks that did not touch each other.
    var u_s = start;
    var u_e: c.off_t = if (to_eof) OFF_MAX else start +| offFromSize(length);
    var u_eof = to_eof;
    var absorbed: [c.MAX_LOCKS]bool = @splat(false);
    var changed = true;
    while (changed) {
        changed = false;
        for (&lt.entries, 0..) |*l, i| {
            if (absorbed[i] or l.active == 0 or l.strict == 0) continue;
            if (!sameAgent(l, agent) or lock_matches_file(l, file) == 0) continue;
            if (closedTouch(u_s, u_e, l.byte_start, lockEnd(l))) {
                absorbed[i] = true;
                changed = true;
                u_s = @min(u_s, l.byte_start);
                u_e = @max(u_e, lockEnd(l));
                if (l.to_eof != 0) u_eof = true;
            }
        }
    }

    var survivor: ?*c.Lock = null;
    for (&lt.entries, 0..) |*l, i| {
        if (!absorbed[i]) continue;
        if (survivor == null) {
            survivor = l;
        } else {
            // merged away: not a release, nobody is told
            l.active = 0;
            lt.count -= 1;
        }
    }

    const now = c.time(null);
    const l = survivor orelse blk: {
        if (lt.count >= c.MAX_LOCKS) return c.LOCK_ERR_FULL;
        var slot: ?*c.Lock = null;
        for (&lt.entries) |*e| {
            if (e.active == 0) {
                slot = e;
                break;
            }
        }
        const s = slot orelse return c.LOCK_ERR_FULL;
        s.id = lt.next_id;
        lt.next_id += 1;
        const agent_slice = std.mem.span(agent);
        rt.copyStrZ(&s.agent, agent_slice);
        rt.copyStrZ(&s.display_agent, agent_slice);
        rt.copyStrZ(&s.file, std.mem.span(file));
        var st: c.struct_stat = undefined;
        if (c.stat(file, &st) == 0) {
            s.dev = st.st_dev;
            s.ino = st.st_ino;
        } else {
            s.dev = 0;
            s.ino = 0;
        }
        s.active = 1;
        s.acquired_at = now;
        s.lease_seconds = 0;
        lt.count += 1;
        break :blk s;
    };

    l.byte_start = u_s;
    l.to_eof = if (u_eof) 1 else 0;
    l.length = if (u_eof) 0 else @intCast(u_e - u_s);
    l.line_start = 0; // line numbers are derived on demand, not stored
    l.line_end = 0;
    l.strict = 1;
    l.ttl_seconds = 0;
    l.last_activity = now;
    if (clampLease(lease_seconds) > 0) l.lease_seconds = clampLease(lease_seconds);
    out_id.* = l.id;
    return c.LOCK_OK;
}

pub export fn lock_renew(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: ?[*:0]const u8,
    lease_seconds: c_int,
) c_int {
    var n: c_int = 0;
    const now = c.time(null);
    for (&lt.entries) |*l| {
        if (l.active == 0 or l.strict == 0 or !sameAgent(l, agent)) continue;
        if (file) |f| {
            if (lock_matches_file(l, f) == 0) continue;
        }
        l.last_activity = now;
        if (clampLease(lease_seconds) > 0) l.lease_seconds = clampLease(lease_seconds);
        n += 1;
    }
    return if (n > 0) n else -1;
}

/// Release the agent's strict locks (all files when `file` is NULL) and tell
/// the release callback about each. Legacy ticket locks are left alone: a
/// stage's commit still needs its lock. Returns how many were released.
pub export fn lock_release_strict(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: ?[*:0]const u8,
) c_int {
    var n: c_int = 0;
    for (&lt.entries) |*l| {
        if (l.active == 0 or l.strict == 0 or !sameAgent(l, agent)) continue;
        if (file) |f| {
            if (lock_matches_file(l, f) == 0) continue;
        }
        lock_release_id(lt, l.id);
        n += 1;
    }
    return n;
}

pub export fn lock_touch(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
    start: c.off_t,
    length: usize,
) c_int {
    var n: c_int = 0;
    const now = c.time(null);
    const end = start +| offFromSize(length);
    for (&lt.entries) |*l| {
        if (l.active == 0 or l.strict == 0 or !sameAgent(l, agent) or lock_matches_file(l, file) == 0) continue;
        if (closedTouch(start, end, l.byte_start, lockEnd(l))) {
            l.last_activity = now;
            n += 1;
        }
    }
    return n;
}

/// Would a strict request by `agent` for [start, start + length] clash with
/// another agent's lock? Returns the blocking lock's id, or 0. Nothing is taken.
pub export fn lock_conflict(
    lt: *const c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
    start: c.off_t,
    length: usize,
) c_int {
    for (&lt.entries) |*l| {
        if (l.active == 0 or sameAgent(l, agent) or lock_matches_file(l, file) == 0) continue;
        if (conflicts(l, start, length, false, true)) return l.id;
    }
    return 0;
}

/// Does the agent hold the whole file: a to-EOF lock from byte 0? (A file it
/// created, or one it claimed whole to delete or rename it.)
pub export fn lock_owns_whole(
    lt: *const c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
) c_int {
    for (&lt.entries) |*l| {
        if (l.active == 0 or l.strict == 0 or !sameAgent(l, agent) or lock_matches_file(l, file) == 0) continue;
        if (l.to_eof != 0 and l.byte_start == 0) return 1;
    }
    return 0;
}

/// Update stored dev/ino on an agent's active strict locks for `file` after
/// the file is created or moved into place.
pub export fn lock_refresh_inode(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
) void {
    var st: c.struct_stat = undefined;
    if (c.stat(file, &st) != 0) return;
    for (&lt.entries) |*l| {
        if (l.active == 0 or l.strict == 0 or !sameAgent(l, agent)) continue;
        if (c.strcmp(&l.file, file) != 0) continue;
        l.dev = st.st_dev;
        l.ino = st.st_ino;
    }
}

pub export fn lock_covers(
    lt: *const c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
    start: c.off_t,
    length: usize,
    out_id: ?*c_int,
) c_int {
    const end = start +| offFromSize(length);
    for (&lt.entries) |*l| {
        if (l.active == 0 or l.strict == 0 or !sameAgent(l, agent) or lock_matches_file(l, file) == 0) continue;
        if (l.byte_start <= start and end <= lockEnd(l)) {
            if (out_id) |p| p.* = l.id;
            return 1;
        }
    }
    return 0;
}

pub export fn lock_splice_applied(
    lt: *c.LockTable,
    agent: [*:0]const u8,
    file: [*:0]const u8,
    start: c.off_t,
    old_length: usize,
    new_length: usize,
) void {
    const old_end = start +| offFromSize(old_length);
    const delta: c.off_t = offFromSize(new_length) -% offFromSize(old_length);
    var covering_done = false;
    for (&lt.entries) |*l| {
        if (l.active == 0 or lock_matches_file(l, file) == 0) continue;
        if (!covering_done and l.strict != 0 and sameAgent(l, agent) and
            l.byte_start <= start and old_end <= lockEnd(l))
        {
            covering_done = true;
            if (l.to_eof == 0) l.length = @intCast(@as(c.off_t, @intCast(l.length)) +% delta);
        } else if (l.byte_start >= old_end) {
            l.byte_start +%= delta;
        }
    }
}

pub export fn lock_release_id(lt: *c.LockTable, id: c_int) void {
    const l = lock_find(lt, id) orelse return;
    l.active = 0;
    lt.count -= 1;
    if (lt.on_release) |cb| cb(l);
}

pub export fn lock_release_agent(lt: *c.LockTable, agent: [*:0]const u8, file: [*:0]const u8) c_int {
    var released: c_int = 0;
    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        if (lock_matches_file(l, file) == 0) continue;
        if (c.strcmp(&l.agent, agent) != 0) continue;
        lock_release_id(lt, l.id);
        released += 1;
    }
    return if (released > 0) 0 else -1;
}

pub export fn lock_release_all_agent(lt: *c.LockTable, agent: [*:0]const u8) c_int {
    var released: c_int = 0;
    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        if (c.strcmp(&l.agent, agent) != 0) continue;
        lock_release_id(lt, l.id);
        released += 1;
    }
    return if (released > 0) 0 else -1;
}

/// Rule 4: adjust locks below edit point.
pub export fn lock_adjust(
    lt: *c.LockTable,
    file: [*:0]const u8,
    edit_offset: c.off_t,
    delta: isize,
) void {
    var st: c.struct_stat = undefined;
    const has_st = c.stat(file, &st) == 0;
    const delta_off: c.off_t = @intCast(delta);

    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        if (lock_matches_file(l, file) == 0) continue;

        if (has_st) {
            l.dev = st.st_dev;
            l.ino = st.st_ino;
        }

        // Lock starts after edit point — shift it.
        if (l.byte_start > edit_offset) {
            l.byte_start = l.byte_start +% delta_off;
        }
        // Edit is inside the lock — grow/shrink the lock.
        else if (edit_offset >= l.byte_start and
            edit_offset < l.byte_start +% offFromSize(l.length))
        {
            const new_len: isize = @as(isize, @bitCast(l.length)) +% delta;
            l.length = @bitCast(new_len);
        }
    }
}

pub export fn lock_adjust_lines(
    lt: *c.LockTable,
    file: [*:0]const u8,
    after_line: u32,
    delta: isize,
) void {
    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        if (lock_matches_file(l, file) == 0) continue;

        if (l.line_start > after_line) {
            l.line_start = addLineDelta(l.line_start, delta);
            l.line_end = addLineDelta(l.line_end, delta);
        } else if (after_line >= l.line_start and after_line <= l.line_end) {
            l.line_end = addLineDelta(l.line_end, delta);
        }
    }
}

/// Rule 7: expire stale locks.
pub export fn lock_expire(lt: *c.LockTable) void {
    const now = c.time(null);
    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        if (l.strict != 0) {
            // inactivity, not age: renewed by the agent or by activity in the lock
            const budget: c_int = if (l.lease_seconds > 0) l.lease_seconds else c.DEFAULT_IDLE;
            if (now - l.last_activity > @as(c.time_t, budget)) lock_release_id(lt, l.id);
            continue;
        }
        if (l.ttl_seconds == 0) continue;
        if (now - l.acquired_at > @as(c.time_t, l.ttl_seconds)) {
            lock_release_id(lt, l.id);
        }
    }
}

pub export fn lock_find(lt: *c.LockTable, lock_id: c_int) ?*c.Lock {
    for (&lt.entries) |*l| {
        if (l.active != 0 and l.id == lock_id) return l;
    }
    return null;
}

// ── tests ──

const testing = std.testing;

var test_table: c.LockTable = undefined;

fn freshTable() *c.LockTable {
    locktable_init(&test_table);
    return &test_table;
}

const Granted = struct { rc: c_int = 0, id: c_int = -1, blocker: c_int = -1 };

fn askFile(lt: *c.LockTable, agent: [*:0]const u8, file: [*:0]const u8, kind: c_int, a: u64, b: u64, lease: c_int) Granted {
    var g: Granted = .{};
    g.rc = lock_request(lt, agent, file, kind, a, b, lease, &g.id, &g.blocker);
    return g;
}

fn ask(lt: *c.LockTable, agent: [*:0]const u8, a: u64, b: u64) Granted {
    return askFile(lt, agent, "/no/such/file", c.LOCK_REQ_BYTES, a, b, 0);
}

test "agents' locks never touch, boundary bytes included" {
    const lt = freshTable();
    const a = ask(lt, "A", 10, 10); // [10, 20]
    try testing.expectEqual(@as(c_int, c.LOCK_OK), a.rc);
    const touching_end = ask(lt, "B", 20, 10);
    try testing.expectEqual(@as(c_int, c.LOCK_ERR_CONFLICT), touching_end.rc);
    try testing.expectEqual(a.id, touching_end.blocker);
    try testing.expectEqual(@as(c_int, c.LOCK_OK), ask(lt, "B", 21, 9).rc);
    try testing.expectEqual(@as(c_int, c.LOCK_ERR_CONFLICT), ask(lt, "B", 0, 10).rc);
    try testing.expectEqual(@as(c_int, c.LOCK_OK), ask(lt, "B", 0, 9).rc);
}

test "an agent's touching and overlapping locks coalesce into one" {
    const lt = freshTable();
    const first = ask(lt, "A", 0, 10);
    const second = ask(lt, "A", 10, 10);
    try testing.expectEqual(first.id, second.id);
    try testing.expectEqual(@as(c_int, 1), lt.count);
    const l = lock_find(lt, first.id).?;
    try testing.expectEqual(@as(c.off_t, 0), l.byte_start);
    try testing.expectEqual(@as(usize, 20), l.length);

    // a request that bridges two locks merges all three
    const far = ask(lt, "A", 30, 10);
    try testing.expect(far.id != first.id);
    try testing.expectEqual(@as(c_int, 2), lt.count);
    const bridge = ask(lt, "A", 20, 10);
    try testing.expectEqual(first.id, bridge.id);
    try testing.expectEqual(@as(c_int, 1), lt.count);
    try testing.expectEqual(@as(usize, 40), lock_find(lt, first.id).?.length);
}

test "to-EOF locks keep everything behind them" {
    const lt = freshTable();
    const eof = askFile(lt, "A", "/no/such/file", c.LOCK_REQ_TO_EOF, 100, 0, 0);
    try testing.expectEqual(@as(c_int, c.LOCK_OK), eof.rc);
    try testing.expectEqual(@as(c_int, 1), lock_find(lt, eof.id).?.to_eof);
    try testing.expectEqual(@as(c_int, c.LOCK_OK), ask(lt, "B", 50, 10).rc);
    try testing.expectEqual(@as(c_int, c.LOCK_ERR_CONFLICT), ask(lt, "B", 90, 10).rc); // touches 100
    try testing.expectEqual(@as(c_int, c.LOCK_ERR_CONFLICT), ask(lt, "B", 10_000, 5).rc);
    // the owner's own range merges into the to-EOF lock
    const merged = ask(lt, "A", 95, 5);
    try testing.expectEqual(eof.id, merged.id);
    try testing.expectEqual(@as(c.off_t, 95), lock_find(lt, eof.id).?.byte_start);
}

test "lock_covers: inclusive ends for insertions, one owner" {
    const lt = freshTable();
    _ = ask(lt, "A", 10, 10);
    var id: c_int = -1;
    try testing.expectEqual(@as(c_int, 1), lock_covers(lt, "A", "/no/such/file", 10, 10, &id));
    try testing.expectEqual(@as(c_int, 1), lock_covers(lt, "A", "/no/such/file", 12, 3, null));
    try testing.expectEqual(@as(c_int, 1), lock_covers(lt, "A", "/no/such/file", 20, 0, null));
    try testing.expectEqual(@as(c_int, 0), lock_covers(lt, "A", "/no/such/file", 21, 0, null));
    try testing.expectEqual(@as(c_int, 0), lock_covers(lt, "A", "/no/such/file", 5, 10, null));
    try testing.expectEqual(@as(c_int, 0), lock_covers(lt, "B", "/no/such/file", 12, 3, null));
}

test "lock_conflict asks without taking; lock_owns_whole means a whole-file claim" {
    const lt = freshTable();
    const a = ask(lt, "A", 10, 10); // [10, 20]
    try testing.expectEqual(a.id, lock_conflict(lt, "B", "/no/such/file", 20, 0)); // touches
    try testing.expectEqual(@as(c_int, 0), lock_conflict(lt, "B", "/no/such/file", 21, 3));
    try testing.expectEqual(@as(c_int, 0), lock_conflict(lt, "A", "/no/such/file", 12, 3)); // own lock
    try testing.expectEqual(@as(c_int, 1), lt.count); // nothing taken

    try testing.expectEqual(@as(c_int, 0), lock_owns_whole(lt, "A", "/no/such/file"));
    _ = askFile(lt, "A", "/f/new", c.LOCK_REQ_TO_EOF, 0, 0, 0);
    try testing.expectEqual(@as(c_int, 1), lock_owns_whole(lt, "A", "/f/new"));
    try testing.expectEqual(@as(c_int, 0), lock_owns_whole(lt, "B", "/f/new"));
    _ = askFile(lt, "A", "/f/tail", c.LOCK_REQ_TO_EOF, 5, 0, 0);
    try testing.expectEqual(@as(c_int, 0), lock_owns_whole(lt, "A", "/f/tail")); // not from 0
}

test "a splice resizes the covering lock and shifts later locks" {
    const lt = freshTable();
    const a = ask(lt, "A", 10, 10);
    const b = ask(lt, "B", 40, 10);
    lock_splice_applied(lt, "A", "/no/such/file", 12, 3, 5); // +2 inside A
    try testing.expectEqual(@as(usize, 12), lock_find(lt, a.id).?.length);
    try testing.expectEqual(@as(c.off_t, 42), lock_find(lt, b.id).?.byte_start);
    lock_splice_applied(lt, "A", "/no/such/file", 22, 0, 4); // insertion at A's end
    try testing.expectEqual(@as(usize, 16), lock_find(lt, a.id).?.length);
    try testing.expectEqual(@as(c.off_t, 46), lock_find(lt, b.id).?.byte_start);
    lock_splice_applied(lt, "A", "/no/such/file", 12, 10, 2); // shrink
    try testing.expectEqual(@as(usize, 8), lock_find(lt, a.id).?.length);
    try testing.expectEqual(@as(c.off_t, 38), lock_find(lt, b.id).?.byte_start);
}

test "inactivity expiry is resettable by renew, touch and a lease" {
    const lt = freshTable();
    const a = ask(lt, "A", 0, 10);
    lock_find(lt, a.id).?.last_activity -= c.DEFAULT_IDLE + 5;
    lock_expire(lt);
    try testing.expectEqual(@as(c_int, 0), lt.count);

    const b = ask(lt, "A", 0, 10);
    lock_find(lt, b.id).?.last_activity -= c.DEFAULT_IDLE + 5;
    try testing.expectEqual(@as(c_int, 1), lock_renew(lt, "A", null, 0));
    lock_expire(lt);
    try testing.expectEqual(@as(c_int, 1), lt.count);

    lock_find(lt, b.id).?.last_activity -= c.DEFAULT_IDLE + 5;
    try testing.expectEqual(@as(c_int, 1), lock_touch(lt, "A", "/no/such/file", 3, 2));
    lock_expire(lt);
    try testing.expectEqual(@as(c_int, 1), lt.count);

    // a longer lease outlives the default; a shorter one is honoured
    _ = lock_renew(lt, "A", null, 3600);
    lock_find(lt, b.id).?.last_activity -= c.DEFAULT_IDLE + 5;
    lock_expire(lt);
    try testing.expectEqual(@as(c_int, 1), lt.count);
    _ = lock_renew(lt, "A", null, 10);
    lock_find(lt, b.id).?.last_activity -= 11;
    lock_expire(lt);
    try testing.expectEqual(@as(c_int, 0), lt.count);
    try testing.expectEqual(@as(c_int, -1), lock_renew(lt, "A", null, 0));
}

test "unlocking releases only strict locks, of one file or of all" {
    const lt = freshTable();
    _ = askFile(lt, "A", "/f/one", c.LOCK_REQ_BYTES, 0, 10, 0);
    _ = askFile(lt, "A", "/f/two", c.LOCK_REQ_BYTES, 0, 10, 0);
    _ = askFile(lt, "B", "/f/one", c.LOCK_REQ_BYTES, 50, 10, 0);
    try testing.expect(lock_acquire(lt, "A", "/f/three", 0, 5, 1, 1) > 0); // legacy ticket lock
    try testing.expectEqual(@as(c_int, 4), lt.count);

    try testing.expectEqual(@as(c_int, 1), lock_release_strict(lt, "A", "/f/one"));
    try testing.expectEqual(@as(c_int, 3), lt.count);
    try testing.expectEqual(@as(c_int, 1), lock_release_strict(lt, "A", null)); // /f/two only
    try testing.expectEqual(@as(c_int, 0), lock_release_strict(lt, "A", null));
    try testing.expectEqual(@as(c_int, 2), lt.count); // B's lock and A's legacy lock stay
}

test "line locks leave the trailing newline out so adjacent lines stay apart" {
    var tmpl: [27:0]u8 = "/tmp/alock-lock-test-XXXXXX".*;
    const fd = c.mkstemp(&tmpl);
    try testing.expect(fd >= 0);
    const content = "aaaa\nbbbb\ncccc\n";
    _ = c.write(fd, content.ptr, content.len);
    _ = c.close(fd);
    defer _ = c.unlink(&tmpl);

    const lt = freshTable();
    const one = askFile(lt, "A", &tmpl, c.LOCK_REQ_LINES, 1, 1, 0);
    try testing.expectEqual(@as(c_int, c.LOCK_OK), one.rc);
    try testing.expectEqual(@as(usize, 4), lock_find(lt, one.id).?.length); // "aaaa", no newline
    // line 2 sits one byte away: a different agent can hold it
    try testing.expectEqual(@as(c_int, c.LOCK_OK), askFile(lt, "B", &tmpl, c.LOCK_REQ_LINES, 2, 2, 0).rc);
    // lines 1-2 together would touch both
    try testing.expectEqual(@as(c_int, c.LOCK_ERR_CONFLICT), askFile(lt, "C", &tmpl, c.LOCK_REQ_LINES, 1, 2, 0).rc);
    try testing.expectEqual(@as(c_int, c.LOCK_ERR_RANGE), askFile(lt, "C", &tmpl, c.LOCK_REQ_LINES, 9, 9, 0).rc);
}

test "legacy line locks keep half-open overlap, but never touch a strict lock" {
    const lt = freshTable();
    try testing.expect(lock_acquire(lt, "A", "/no/such/file", 0, 10, 1, 1) > 0);
    try testing.expect(lock_acquire(lt, "B", "/no/such/file", 10, 10, 2, 2) > 0); // adjacent: fine
    try testing.expectEqual(@as(c_int, c.LOCK_ERR_CONFLICT), ask(lt, "C", 20, 5).rc); // touches B at 20
    try testing.expectEqual(@as(c_int, c.LOCK_OK), ask(lt, "C", 21, 5).rc);
    try testing.expectEqual(@as(c_int, -1), lock_acquire(lt, "D", "/no/such/file", 26, 5, 3, 3)); // touches C [21,26]
}
