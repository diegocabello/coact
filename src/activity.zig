//! Activity shares the daemon command socket. Slow viewers never block writers.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;

const HISTORY_BYTES: usize = 16 * 1024 * 1024;
const HISTORY_MAX_EVENTS: usize = 1024;
const VIEWER_MAX: usize = 64;
const VIEWER_MAX_BYTES: usize = HISTORY_BYTES * 2;
const CLIENT_REQ_MAX: usize = 16384;

const Packet = struct {
    refcount: usize = 1,
    bytes: []u8,

    fn create(owned_bytes: []u8) ?*Packet {
        const pkt = rt.allocator.create(Packet) catch {
            rt.allocator.free(owned_bytes);
            return null;
        };
        pkt.* = .{ .bytes = owned_bytes };
        return pkt;
    }

    fn retain(self: *Packet) *Packet {
        self.refcount += 1;
        return self;
    }

    fn release(self: *Packet) void {
        self.refcount -= 1;
        if (self.refcount == 0) {
            rt.allocator.free(self.bytes);
            rt.allocator.destroy(self);
        }
    }
};

const HistoryEntry = struct { seq: u64, packet: *Packet };

const Viewer = struct {
    fd: c_int,
    queue: std.Deque(*Packet) = .empty,
    offset: usize = 0,
    bytes: usize = 0,

    fn deinit(self: *Viewer) void {
        _ = c.close(self.fd);
        while (self.queue.popFront()) |pkt| pkt.release();
        self.queue.deinit(rt.allocator);
    }
};

const Hub = struct {
    initialized: bool = false,
    epoch_buf: [64]u8 = undefined,
    epoch_len: usize = 0,
    seq: u64 = 0,
    history: std.Deque(HistoryEntry) = .empty,
    bytes: usize = 0,
    viewers: std.ArrayList(Viewer) = .empty,

    fn ensureInit(self: *Hub) void {
        if (self.initialized) return;
        var tok: [48]u8 = undefined;
        if (generateTokenBuf(&tok)) {
            @memcpy(self.epoch_buf[0..48], &tok);
            self.epoch_len = 48;
        } else {
            const s = std.fmt.bufPrint(&self.epoch_buf, "{d}", .{c.getpid()}) catch "0";
            self.epoch_len = s.len;
        }
        self.initialized = true;
    }

    fn epoch(self: *const Hub) []const u8 {
        return self.epoch_buf[0..self.epoch_len];
    }

    fn popHistoryFront(self: *Hub) void {
        if (self.history.popFront()) |old| {
            self.bytes -= old.packet.bytes.len;
            old.packet.release();
        }
    }
};

pub const Mutex = struct {
    inner: std.Io.Mutex = .init,

    pub fn lock(self: *Mutex) void {
        self.inner.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    }

    pub fn unlock(self: *Mutex) void {
        self.inner.unlock(std.Io.Threaded.global_single_threaded.io());
    }
};

var hub_mutex: Mutex = .{};
var hub_state: Hub = .{};

pub fn generateTokenBuf(out: *[48]u8) bool {
    var raw: [24]u8 = undefined;
    if (c.account_random(&raw, raw.len) != 0) return false;
    out.* = std.fmt.bytesToHex(raw, .lower);
    return true;
}

pub fn unixSeconds() u64 {
    const t = c.time(null);
    return if (t < 0) 0 else @intCast(t);
}

/// Write a JSON-quoted string, converting any invalid UTF-8 sequences to U+FFFD
/// to match Rust's `String::from_utf8_lossy` + `serde_json`.
pub fn writeJsonStringLossy(writer: *std.Io.Writer, bytes: []const u8) std.Io.Writer.Error!void {
    try writer.writeByte('"');
    var i: usize = 0;
    while (i < bytes.len) {
        const b = bytes[i];
        if (b < 0x80) {
            switch (b) {
                '"' => try writer.writeAll("\\\""),
                '\\' => try writer.writeAll("\\\\"),
                '\n' => try writer.writeAll("\\n"),
                '\r' => try writer.writeAll("\\r"),
                '\t' => try writer.writeAll("\\t"),
                0x08 => try writer.writeAll("\\b"),
                0x0c => try writer.writeAll("\\f"),
                0x00...0x07, 0x0b, 0x0e...0x1f => try writer.print("\\u{x:0>4}", .{b}),
                else => try writer.writeByte(b),
            }
            i += 1;
        } else {
            const seq_len = std.unicode.utf8ByteSequenceLength(b) catch {
                try writer.writeAll("\xef\xbf\xbd");
                i += 1;
                continue;
            };
            if (i + seq_len <= bytes.len) {
                if (std.unicode.utf8Decode(bytes[i .. i + seq_len])) |_| {
                    try writer.writeAll(bytes[i .. i + seq_len]);
                    i += seq_len;
                    continue;
                } else |_| {}
            }
            try writer.writeAll("\xef\xbf\xbd");
            i += 1;
        }
    }
    try writer.writeByte('"');
}

pub const LossyStr = struct {
    s: []const u8,
    pub fn jsonStringify(self: LossyStr, jw: *std.json.Stringify) std.Io.Writer.Error!void {
        try jw.beginWriteRaw();
        try writeJsonStringLossy(jw.writer, self.s);
        jw.endWriteRaw();
    }
};

const RawJson = struct {
    s: []const u8,
    pub fn jsonStringify(self: RawJson, jw: *std.json.Stringify) std.Io.Writer.Error!void {
        try jw.beginWriteRaw();
        try jw.writer.writeAll(self.s);
        jw.endWriteRaw();
    }
};

const LossyLines = struct {
    bytes: []const u8,
    pub fn jsonStringify(self: LossyLines, jw: *std.json.Stringify) std.Io.Writer.Error!void {
        try jw.beginArray();
        if (self.bytes.len > 0) {
            const trimmed = if (self.bytes[self.bytes.len - 1] == '\n') self.bytes[0 .. self.bytes.len - 1] else self.bytes;
            var it = std.mem.splitScalar(u8, trimmed, '\n');
            while (it.next()) |line| try jw.write(LossyStr{ .s = line });
        }
        try jw.endArray();
    }
};

fn takeUtf8Chars(s: []const u8, max_chars: usize) []const u8 {
    var count: usize = 0;
    var i: usize = 0;
    while (i < s.len and count < max_chars) : (count += 1) {
        const step = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        i = @min(s.len, i + step);
    }
    return s[0..i];
}

pub const ToolEventResult = union(enum) {
    ok: []u8,
    err: struct { status: u64, message: []const u8 },
};

fn buildToolEvent(allocator: std.mem.Allocator, obj: std.json.ObjectMap, root_override: ?[]const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("kind");
    try jw.write("tool");
    try jw.objectField("file");
    try jw.write("");
    try jw.objectField("timestamp");
    try jw.write(unixSeconds());

    const fields = [_]struct { key: []const u8, limit: usize }{
        .{ .key = "id", .limit = 128 },
        .{ .key = "agent", .limit = 128 },
        .{ .key = "tool", .limit = 256 },
        .{ .key = "detail", .limit = 1024 },
        .{ .key = "result", .limit = 32 },
        .{ .key = "root", .limit = 4096 },
        .{ .key = "run_id", .limit = 64 },
    };
    for (fields) |fl| {
        if (root_override != null and std.mem.eql(u8, fl.key, "root")) continue;
        if (obj.get(fl.key)) |v| {
            if (v == .string) {
                try jw.objectField(fl.key);
                try jw.write(LossyStr{ .s = takeUtf8Chars(v.string, fl.limit) });
            }
        }
    }
    if (root_override) |r| {
        try jw.objectField("root");
        try jw.write(LossyStr{ .s = r });
    }
    try jw.endObject();
    return try out.toOwnedSlice();
}

/// Validate and sanitize an incoming tool activity event JSON payload.
pub fn validateToolEvent(allocator: std.mem.Allocator, raw: []const u8, root_override: ?[]const u8) ToolEventResult {
    if (raw.len > CLIENT_REQ_MAX) return .{ .err = .{ .status = 413, .message = "Tool event too large" } };
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch
        return .{ .err = .{ .status = 400, .message = "Invalid tool event" } };
    defer parsed.deinit();

    if (parsed.value != .object) return .{ .err = .{ .status = 400, .message = "Only tool activity may be submitted" } };
    const kind_val = parsed.value.object.get("kind") orelse
        return .{ .err = .{ .status = 400, .message = "Only tool activity may be submitted" } };
    if (kind_val != .string or !std.mem.eql(u8, kind_val.string, "tool"))
        return .{ .err = .{ .status = 400, .message = "Only tool activity may be submitted" } };

    const owned = buildToolEvent(allocator, parsed.value.object, root_override) catch
        return .{ .err = .{ .status = 500, .message = "Out of memory" } };
    return .{ .ok = owned };
}

fn encodePacket(val: anytype) ?[]u8 {
    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    errdefer out.deinit();
    std.json.Stringify.value(val, .{ .emit_null_optional_fields = false }, &out.writer) catch return null;
    out.writer.writeByte('\n') catch return null;
    return out.toOwnedSlice() catch null;
}

/// Publish a serialized JSON object representing an activity event.
/// Ensures the event is a JSON object and has a non-empty `"id"` string field.
pub fn publishJson(event_json: []const u8) void {
    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, event_json, .{}) catch return;
    defer parsed.deinit();
    if (parsed.value != .object) return;

    const needs_id = blk: {
        const id_val = parsed.value.object.get("id") orelse break :blk true;
        break :blk id_val != .string or id_val.string.len == 0;
    };

    var patched: ?[]u8 = null;
    defer if (patched) |pe| rt.allocator.free(pe);

    const final_event_json: []const u8 = if (needs_id) blk: {
        var tok_buf: [48]u8 = undefined;
        const tok_slice: []const u8 = if (generateTokenBuf(&tok_buf)) &tok_buf else "";
        var ev_out: std.Io.Writer.Allocating = .init(rt.allocator);
        errdefer ev_out.deinit();
        var jw: std.json.Stringify = .{ .writer = &ev_out.writer };
        jw.beginObject() catch return;
        jw.objectField("id") catch return;
        jw.write(LossyStr{ .s = tok_slice }) catch return;
        var it = parsed.value.object.iterator();
        while (it.next()) |entry| {
            if (std.mem.eql(u8, entry.key_ptr.*, "id")) continue;
            jw.objectField(entry.key_ptr.*) catch return;
            jw.write(entry.value_ptr.*) catch return;
        }
        jw.endObject() catch return;
        patched = ev_out.toOwnedSlice() catch return;
        break :blk patched.?;
    } else event_json;

    hub_mutex.lock();
    defer hub_mutex.unlock();

    hub_state.ensureInit();
    hub_state.seq += 1;
    const seq = hub_state.seq;

    const pkt_bytes = encodePacket(.{
        .Cursor = .{ .Epoch = LossyStr{ .s = hub_state.epoch() }, .Seq = seq },
        .Event = RawJson{ .s = final_event_json },
    }) orelse return;
    if (pkt_bytes.len > HISTORY_BYTES) {
        rt.allocator.free(pkt_bytes);
        return;
    }

    const pkt = Packet.create(pkt_bytes) orelse return;
    hub_state.history.pushBack(rt.allocator, .{ .seq = seq, .packet = pkt }) catch {
        pkt.release();
        return;
    };
    hub_state.bytes += pkt.bytes.len;

    while (hub_state.history.len > HISTORY_MAX_EVENTS or hub_state.bytes > HISTORY_BYTES) {
        hub_state.popHistoryFront();
    }

    var i: usize = 0;
    while (i < hub_state.viewers.items.len) {
        const viewer = &hub_state.viewers.items[i];
        if (viewer.bytes + pkt.bytes.len > VIEWER_MAX_BYTES) {
            viewer.deinit();
            _ = hub_state.viewers.orderedRemove(i);
            continue;
        }
        viewer.queue.pushBack(rt.allocator, pkt.retain()) catch {
            pkt.release();
            viewer.deinit();
            _ = hub_state.viewers.orderedRemove(i);
            continue;
        };
        viewer.bytes += pkt.bytes.len;
        i += 1;
    }
}

pub export fn activity_client(fd: c_int, data: ?[*]const u8, size: usize) callconv(.c) void {
    const ptr = data orelse return;
    if (size > CLIENT_REQ_MAX) return;

    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, ptr[0..size], .{}) catch return;
    defer parsed.deinit();
    if (parsed.value != .object) return;
    const obj = parsed.value.object;
    const cmd_val = obj.get("cmd") orelse return;
    if (cmd_val != .string) return;

    if (std.mem.eql(u8, cmd_val.string, "activity")) {
        var ev_out: std.Io.Writer.Allocating = .init(rt.allocator);
        defer ev_out.deinit();
        if (obj.get("event")) |ev| {
            std.json.Stringify.value(ev, .{}, &ev_out.writer) catch return;
        } else {
            ev_out.writer.writeAll("null") catch return;
        }
        switch (validateToolEvent(rt.allocator, ev_out.written(), null)) {
            .ok => |event_json| {
                defer rt.allocator.free(event_json);
                publishJson(event_json);
            },
            .err => {},
        }
        return;
    }
    if (!std.mem.eql(u8, cmd_val.string, "watch")) return;

    var req_epoch: []const u8 = "";
    var req_seq: u64 = 0;
    if (obj.get("cursor")) |cur| {
        if (cur == .object) {
            if (cur.object.get("Epoch")) |ep| if (ep == .string) {
                req_epoch = ep.string;
            };
            if (cur.object.get("Seq")) |sq| if (sq == .integer and sq.integer >= 0) {
                req_seq = @intCast(sq.integer);
            };
        }
    }
    const tail: bool = if (obj.get("tail")) |tv| (tv == .bool and tv.bool) else false;

    hub_mutex.lock();
    defer hub_mutex.unlock();

    hub_state.ensureInit();
    if (hub_state.viewers.items.len >= VIEWER_MAX) return;

    const copied = c.dup(fd);
    if (copied < 0) return;
    const flags = c.fcntl(copied, c.F_GETFL, @as(c_int, 0));
    if (flags < 0 or c.fcntl(copied, c.F_SETFL, flags | c.O_NONBLOCK) < 0) {
        _ = c.close(copied);
        return;
    }

    const first: u64 = if (hub_state.history.front()) |f| f.seq else hub_state.seq + 1;
    const same_epoch = std.mem.eql(u8, req_epoch, hub_state.epoch());
    const gap = req_epoch.len > 0 and (!same_epoch or (req_seq +| 1 < first) or (req_seq > hub_state.seq));

    const Cursor = struct { Epoch: LossyStr, Seq: u64 };
    const status_bytes = encodePacket(.{
        .Status = LossyStr{ .s = if (gap) "Activity history changed or expired; some events could not be replayed." else "" },
        .Cursor = if (tail) Cursor{ .Epoch = .{ .s = hub_state.epoch() }, .Seq = hub_state.seq } else null,
    }) orelse {
        _ = c.close(copied);
        return;
    };
    const status_pkt = Packet.create(status_bytes) orelse {
        _ = c.close(copied);
        return;
    };

    var viewer: Viewer = .{ .fd = copied };
    viewer.queue.pushBack(rt.allocator, status_pkt) catch {
        status_pkt.release();
        viewer.deinit();
        return;
    };
    viewer.bytes = status_pkt.bytes.len;

    if (!tail) {
        var it = hub_state.history.iterator();
        while (it.next()) |entry| {
            if (!same_epoch or entry.seq > req_seq) {
                viewer.queue.pushBack(rt.allocator, entry.packet.retain()) catch {
                    entry.packet.release();
                    viewer.deinit();
                    return;
                };
                viewer.bytes += entry.packet.bytes.len;
            }
        }
    }

    hub_state.viewers.append(rt.allocator, viewer) catch viewer.deinit();
}

pub export fn activity_poll() callconv(.c) c_int {
    hub_mutex.lock();
    defer hub_mutex.unlock();

    var i: usize = 0;
    while (i < hub_state.viewers.items.len) {
        var keep = true;
        const v = &hub_state.viewers.items[i];

        var probe: [1]u8 = undefined;
        const rn = c.read(v.fd, &probe, 1);
        if (rn == 0 or (rn < 0 and blk: {
            const err = rt.errnoVal();
            break :blk err != c.EAGAIN and err != c.EWOULDBLOCK and err != c.EINTR;
        })) keep = false;

        while (keep) {
            const pkt = v.queue.front() orelse break;
            const rem = pkt.bytes[v.offset..];
            const wn = c.write(v.fd, rem.ptr, rem.len);
            if (wn > 0) {
                const written: usize = @intCast(wn);
                v.offset += written;
                v.bytes -= written;
                if (v.offset == pkt.bytes.len) {
                    if (v.queue.popFront()) |done| done.release();
                    v.offset = 0;
                }
            } else if (wn < 0 and rt.errnoVal() == c.EINTR) {
                continue;
            } else if (wn < 0 and (rt.errnoVal() == c.EAGAIN or rt.errnoVal() == c.EWOULDBLOCK)) {
                break;
            } else {
                keep = false;
            }
        }

        if (!keep) {
            v.deinit();
            _ = hub_state.viewers.orderedRemove(i);
        } else {
            i += 1;
        }
    }
    return @intCast(hub_state.viewers.items.len);
}

fn publishEventStruct(val: anytype) void {
    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer out.deinit();
    std.json.Stringify.value(val, .{ .emit_null_optional_fields = false }, &out.writer) catch return;
    publishJson(out.written());
}

fn newEventId(buf: *[48]u8) []const u8 {
    return if (generateTokenBuf(buf)) buf else "";
}

pub export fn activity_edit(
    file: ?[*:0]const u8,
    agent: ?[*:0]const u8,
    author: ?[*:0]const u8,
    start: u32,
    end: u32,
    before: ?[*]const u8,
    before_size: usize,
    after: ?[*]const u8,
    after_size: usize,
) callconv(.c) void {
    var id_buf: [48]u8 = undefined;
    publishEventStruct(.{
        .id = LossyStr{ .s = newEventId(&id_buf) },
        .kind = "edit",
        .file = LossyStr{ .s = rt.cstrSlice(file) },
        .agent = LossyStr{ .s = rt.cstrSlice(agent) },
        .author = LossyStr{ .s = rt.cstrSlice(author) },
        .line_start = start,
        .line_end = end,
        .timestamp = unixSeconds(),
        .old_lines = LossyLines{ .bytes = if (before != null and before_size > 0) before.?[0..before_size] else "" },
        .new_lines = LossyLines{ .bytes = if (after != null and after_size > 0) after.?[0..after_size] else "" },
    });
}

pub export fn activity_lock(
    file: ?[*:0]const u8,
    agent: ?[*:0]const u8,
    start: u32,
    end: u32,
    result: ?[*:0]const u8,
    blocker: ?[*:0]const u8,
    detail: ?[*:0]const u8,
) callconv(.c) void {
    var id_buf: [48]u8 = undefined;
    const agent_s = rt.cstrSlice(agent);
    publishEventStruct(.{
        .id = LossyStr{ .s = newEventId(&id_buf) },
        .kind = "lock",
        .file = LossyStr{ .s = rt.cstrSlice(file) },
        .agent = LossyStr{ .s = agent_s },
        .author = LossyStr{ .s = agent_s },
        .line_start = start,
        .line_end = end,
        .timestamp = unixSeconds(),
        .result = LossyStr{ .s = rt.cstrSlice(result) },
        .conflict_agent = if (blocker) |b| LossyStr{ .s = std.mem.span(b) } else null,
        .detail = if (detail) |d| LossyStr{ .s = std.mem.span(d) } else null,
    });
}

pub export fn activity_release(
    file: ?[*:0]const u8,
    agent: ?[*:0]const u8,
    author: ?[*:0]const u8,
    start: u32,
    end: u32,
) callconv(.c) void {
    var id_buf: [48]u8 = undefined;
    publishEventStruct(.{
        .id = LossyStr{ .s = newEventId(&id_buf) },
        .kind = "lock",
        .file = LossyStr{ .s = rt.cstrSlice(file) },
        .agent = LossyStr{ .s = rt.cstrSlice(agent) },
        .author = LossyStr{ .s = rt.cstrSlice(author) },
        .line_start = start,
        .line_end = end,
        .timestamp = unixSeconds(),
        .result = "released",
    });
}
