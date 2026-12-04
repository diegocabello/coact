//! Separate-account decision flow. Core owns filesystem, lock, nab and codec APIs.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const merge = @import("merge.zig");
const activity = @import("activity.zig");
const io = @import("account_io.zig");
const syntax = @import("syntax.zig");
const config = @import("config.zig");
const nfs = @import("nfs.zig");

pub const Value = c.DtobValue;
pub const Locks = c.LockTable;
pub const Range = c.AccountRange;

pub const account_safe = io.account_safe;
pub extern "c" fn account_notify(path: [*:0]const u8, session: [*:0]const u8, start: u32, end: u32, author: [*:0]const u8, before: ?[*]const u8, before_size: usize, after: ?[*]const u8, after_size: usize) void;

pub fn contentLimit() usize {
    return io.account_content_limit();
}
pub fn frameLimit() usize {
    return contentLimit() + 64 * 1024;
}

pub const Fail = error{Fail};

pub const Err = struct {
    status: u64 = 500,
    message: []u8 = @constCast(""),
    owned: bool = false,

    pub fn deinit(self: *Err) void {
        if (self.owned) rt.allocator.free(self.message);
        self.* = .{};
    }

    pub fn set(self: *Err, status: u64, msg: []const u8) Fail {
        if (self.owned) rt.allocator.free(self.message);
        self.* = .{ .status = status, .message = @constCast(msg), .owned = false };
        return error.Fail;
    }

    pub fn setOwned(self: *Err, status: u64, msg: []u8) Fail {
        if (self.owned) rt.allocator.free(self.message);
        self.* = .{ .status = status, .message = msg, .owned = true };
        return error.Fail;
    }

    pub fn fmt(self: *Err, status: u64, comptime f: []const u8, args: anytype, fallback: []const u8) Fail {
        const msg = std.fmt.allocPrint(rt.allocator, f, args) catch return self.set(status, fallback);
        return self.setOwned(status, msg);
    }

    pub fn oom(self: *Err) Fail {
        return self.set(500, "Out of memory");
    }
};

pub const Message = struct {
    ptr: ?*Value,

    pub fn init() Message {
        return .{ .ptr = c.dtob_kvset() };
    }
    pub fn deinit(self: *Message) void {
        if (self.ptr) |p| {
            c.dtob_free(p);
            self.ptr = null;
        }
    }
    pub fn number(self: *Message, key: [*:0]const u8, value: u64) void {
        if (self.ptr) |p| io.account_put(p, key, c.dtob_uint(value));
    }
    pub fn int(self: *Message, key: [*:0]const u8, value: i64) void {
        if (self.ptr) |p| io.account_put(p, key, c.dtob_int(value));
    }
    pub fn val(self: *Message, key: [*:0]const u8, v: ?*Value) void {
        if (self.ptr) |p| io.account_put(p, key, v);
    }
    pub fn bytes(self: *Message, key: [*:0]const u8, value: []const u8) void {
        if (self.ptr) |p| {
            const raw_ptr: ?[*]const u8 = if (value.len == 0) @ptrCast("") else value.ptr;
            io.account_put(p, key, c.dtob_raw(raw_ptr, value.len));
        }
    }
    pub fn text(self: *Message, key: [*:0]const u8, value: []const u8) void {
        self.bytes(key, value);
    }
    pub fn intoRaw(self: *Message) ?*Value {
        const p = self.ptr;
        self.ptr = null;
        return p;
    }
};

pub fn okMessage() Message {
    var m = Message.init();
    m.number("ok", 1);
    m.number("status", 200);
    return m;
}

pub fn errorMessage(status: u64, message: []const u8) Message {
    var m = Message.init();
    m.number("ok", 0);
    m.number("status", status);
    m.text("error", message);
    return m;
}

pub fn getNumber(req: ?*const Value, key: [*:0]const u8) u64 {
    return c.dtob_kvset_uint(req, key);
}

pub fn getRawSlice(req: ?*const Value, key: [*:0]const u8, limit: usize, err: *Err) Fail![]const u8 {
    var size: usize = 0;
    const ptr = c.dtob_kvset_raw(req, key, &size);
    if (size > limit or (size > 0 and ptr == null)) return err.set(400, "Field exceeds limit");
    return if (size == 0) "" else ptr[0..size];
}

pub fn getText(req: ?*const Value, key: [*:0]const u8, limit: usize, err: *Err) Fail![]const u8 {
    const data = try getRawSlice(req, key, limit, err);
    if (std.mem.indexOfScalar(u8, data, 0) != null) return err.set(400, "NUL in text field");
    if (!std.unicode.utf8ValidateSlice(data)) return err.set(400, "Invalid UTF-8 field");
    return data;
}

pub fn dupZ(s: []const u8, err: *Err) Fail![:0]u8 {
    return rt.allocator.dupeSentinel(u8, s, 0) catch return err.oom();
}

pub fn hashBuf(data: []const u8, out: *[65]u8) []const u8 {
    return io.hashBytesHex(data, out);
}

pub fn tokenAlloc(err: *Err) Fail![]u8 {
    var buf: [48]u8 = undefined;
    if (!activity.generateTokenBuf(&buf)) return err.set(500, "Cannot allocate ticket");
    return rt.allocator.dupe(u8, &buf) catch return err.oom();
}

pub fn quoteJson(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    try activity.writeJsonStringLossy(&out.writer, s);
    return try out.toOwnedSlice();
}

pub fn nowNs() u64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK_MONOTONIC, &ts);
    return @as(u64, @intCast(ts.tv_sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.tv_nsec));
}

fn proposalReplacement(req: ?*const Value, ancestor: []const u8, err: *Err) Fail![]u8 {
    const replacement = try getRawSlice(req, "replacement", contentLimit(), err);
    const splice_mode = getNumber(req, "splice");
    if (splice_mode == 0) return rt.allocator.dupe(u8, replacement) catch return err.oom();
    if (splice_mode != 1) return err.set(400, "Unsupported splice format");

    const start = std.math.cast(usize, getNumber(req, "edit_start")) orelse std.math.maxInt(usize);
    const length = std.math.cast(usize, getNumber(req, "edit_length")) orelse std.math.maxInt(usize);
    if (start > ancestor.len or length > ancestor.len - start) return err.set(400, "Splice extends outside staged range");

    const size = ancestor.len - length + replacement.len;
    if (size > contentLimit()) return err.set(413, "Result exceeds 128 MiB");
    const result = rt.allocator.alloc(u8, size) catch return err.oom();
    @memcpy(result[0..start], ancestor[0..start]);
    @memcpy(result[start .. start + replacement.len], replacement);
    @memcpy(result[start + replacement.len ..], ancestor[start + length ..]);
    return result;
}

const TargetSnap = struct {
    snap: io.Snap,
    mode: c_uint,
    exists: bool,

    fn deinit(self: *TargetSnap) void {
        self.snap.deinit();
    }
};

fn readTarget(path: []const u8, err: *Err) Fail!TargetSnap {
    const path_z = try dupZ(path, err);
    defer rt.allocator.free(path_z);
    if (account_safe(path_z.ptr) == 0) return err.set(403, "Unsafe target permissions or parent path");
    var mode: c_uint = 0o644;
    var exists = false;
    const snap = io.Snap.fromPath(path_z.ptr, &mode, &exists) catch |e| switch (e) {
        error.OutOfMemory => return err.oom(),
        else => return err.set(400, "Cannot read regular target (maximum 128 MiB)"),
    };
    return .{ .snap = snap, .mode = mode, .exists = exists };
}

fn historyEnabled(err: *Err, fallback: []const u8) Fail!bool {
    var err_buf: [512]u8 = @splat(0);
    const enabled = c.history_enabled(&err_buf, err_buf.len);
    if (enabled < 0) {
        const msg = rt.allocator.dupe(u8, std.mem.sliceTo(&err_buf, 0)) catch return err.set(500, fallback);
        return err.setOwned(500, msg);
    }
    return enabled > 0;
}

fn checkSyntaxFile(path_z: [*:0]const u8, candidate_z: [*:0]const u8, err: *Err) Fail!void {
    switch (syntax.syntaxCheckFile(path_z, candidate_z)) {
        1 => {},
        0 => return err.set(422, "Candidate failed configured syntax check"),
        else => return err.set(500, "Configured syntax checker could not run"),
    }
}

fn notifyEdit(
    path_z: [*:0]const u8,
    session_z: [*:0]const u8,
    start: u32,
    end: u32,
    author_z: [*:0]const u8,
    before: []const u8,
    after: []const u8,
) void {
    account_notify(
        path_z,
        session_z,
        start,
        end,
        author_z,
        if (before.len == 0) @ptrCast("") else before.ptr,
        before.len,
        if (after.len == 0) @ptrCast("") else after.ptr,
        after.len,
    );
}

fn freeStrList(list: *std.ArrayList([]u8)) void {
    for (list.items) |s| rt.allocator.free(s);
    list.deinit(rt.allocator);
}

fn writeJsonKv(w: anytype, prefix: []const u8, value: []const u8) !void {
    try w.writeAll(prefix);
    try activity.writeJsonStringLossy(w, value);
}

fn plausibleSnap(path: []const u8, snap: *const io.Snap, err: *Err) Fail!bool {
    const path_z = try dupZ(path, err);
    defer rt.allocator.free(path_z);
    const rc: c_int = if (snap.data) |d|
        c.syntax_check(path_z.ptr, if (d.len == 0) @ptrCast("") else @ptrCast(d.ptr), d.len)
    else
        syntax.syntaxCheckFile(path_z.ptr, path_z.ptr);
    return switch (rc) {
        1 => true,
        0 => false,
        else => err.set(500, "Configured syntax checker could not run"),
    };
}

fn computeRange(path_z: [*:0]const u8, snap: *const io.Snap, ls: u64, le: u64, err: *Err) Fail!Range {
    return snap.computeRange(path_z, ls, le) catch |e| switch (e) {
        error.InvalidRange => err.set(400, "Invalid line range"),
        error.BeyondEof => err.set(400, "Range starts beyond EOF"),
        else => err.set(500, "Cannot read target"),
    };
}

fn mergeRange(base: []const u8, proposed: []const u8, current: []const u8, err: *Err) Fail![]u8 {
    if (std.mem.eql(u8, current, base) or std.mem.eql(u8, current, proposed))
        return rt.allocator.dupe(u8, proposed) catch return err.oom();
    if (std.mem.eql(u8, proposed, base))
        return rt.allocator.dupe(u8, current) catch return err.oom();
    if (std.mem.indexOfScalar(u8, base, 0) != null or
        std.mem.indexOfScalar(u8, proposed, 0) != null or
        std.mem.indexOfScalar(u8, current, 0) != null)
        return err.set(409, "Three-way merge conflict: binary range changed since staging");
    return merge.mergeBytes(rt.allocator, base, proposed, current) catch |e| switch (e) {
        error.Conflict => err.set(409, "Three-way merge conflict in locked range; reconcile proposal and retry"),
        error.OutOfMemory => err.oom(),
    };
}

fn liveLock(lt: ?*Locks, id: c_int) ?Range {
    var r: Range = .{ .start = 0, .length = 0, .line_start = 0, .line_end = 0 };
    return if (c.account_lock_get(lt, id, &r) != 0) r else null;
}

// ── byte-range locks (see LOCKS.md) ──
//
// No ticket and no staged copy: an agent takes a range, edits the file, and the
// lock table decides which writes are inside it. The session is the agent.

fn leaseArg(req: ?*const Value) c_int {
    const max: u64 = @intCast(c.LOCK_MAX_LEASE);
    return @intCast(@min(getNumber(req, "lease_seconds"), max));
}

fn rangeLock(req: ?*const Value, session: []const u8, lt: ?*Locks, err: *Err) Fail!Message {
    const path = try getText(req, "file", 4095, err);
    if (!std.mem.startsWith(u8, path, "/")) return err.set(400, "Expected canonical absolute path");
    const sha = try getText(req, "blake3", 64, err);
    const author = try getText(req, "author", 32, err);
    if (getNumber(req, "remote") != 0 and sha.len == 0)
        return err.set(400, "Remote locks require content BLAKE3-256");
    const kind = getNumber(req, "kind");
    if (kind < c.LOCK_REQ_BYTES or kind > c.LOCK_REQ_TO_EOF) return err.set(400, "Unknown lock kind");
    const a = getNumber(req, "a");
    const b = getNumber(req, "b");

    var current = try readTarget(path, err);
    defer current.deinit();
    if (sha.len > 0 and !std.mem.eql(u8, sha, current.snap.blake3Hex()))
        return err.set(409, "Content BLAKE3-256 differs from authoritative master");
    // a not-yet-existing file can only be claimed whole
    if (!current.exists and !(kind == c.LOCK_REQ_TO_EOF and a == 0))
        return err.set(400, "File does not exist");
    // byte ranges must lie inside the file; an empty range at its end is an
    // insertion point and is fine
    const size: u64 = current.snap.len;
    if (kind == c.LOCK_REQ_BYTES and (a > size or b > size - a))
        return err.set(400, "Byte range is outside the file");
    if (kind == c.LOCK_REQ_TO_EOF and a > size)
        return err.set(400, "Start is past the end of the file");

    const path_z = try dupZ(path, err);
    defer rt.allocator.free(path_z);
    const session_z = try dupZ(session, err);
    defer rt.allocator.free(session_z);
    c.lock_expire(lt);

    var id: c_int = -1;
    var blocker: c_int = -1;
    switch (c.lock_request(lt, session_z.ptr, path_z.ptr, @intCast(kind), a, b, leaseArg(req), &id, &blocker)) {
        c.LOCK_OK => {},
        c.LOCK_ERR_CONFLICT => {
            const held = c.lock_find(lt, blocker);
            const holder: []const u8 = if (held != null) std.mem.sliceTo(held.*.display_agent[0..], 0) else "another agent";
            return err.fmt(409, "{s} holds a lock touching that range", .{holder}, "Range locked by another agent");
        },
        c.LOCK_ERR_FULL => return err.set(503, "Lock table capacity reached"),
        else => return err.set(400, "Invalid lock range"),
    }
    const granted = c.lock_find(lt, id);
    if (granted == null) return err.set(500, "Lock vanished");
    const l: *c.Lock = granted;
    // the name conflict messages show: the requester's author when given
    if (author.len > 0) rt.copyStrZ(&l.display_agent, author);

    var res = okMessage();
    res.number("lock", @intCast(id));
    res.number("byte_start", @intCast(l.byte_start));
    res.number("length", l.length);
    res.number("to_eof", @intCast(l.to_eof));
    res.number("lease_seconds", @intCast(if (l.lease_seconds > 0) l.lease_seconds else c.DEFAULT_IDLE));
    res.text("blake3", current.snap.blake3Hex());
    return res;
}

fn rangeRenew(req: ?*const Value, session: []const u8, lt: ?*Locks, err: *Err) Fail!Message {
    const path = try getText(req, "file", 4095, err);
    const session_z = try dupZ(session, err);
    defer rt.allocator.free(session_z);
    const path_z: ?[:0]u8 = if (path.len > 0) try dupZ(path, err) else null;
    defer if (path_z) |p| rt.allocator.free(p);
    c.lock_expire(lt); // a lock that already lapsed is gone, not renewed
    const n = c.lock_renew(lt, session_z.ptr, if (path_z) |p| p.ptr else null, leaseArg(req));
    if (n < 0) return err.set(404, "No range locks to renew");
    var res = okMessage();
    res.number("renewed", @intCast(n));
    return res;
}

fn rangeRelease(req: ?*const Value, session: []const u8, lt: ?*Locks, err: *Err) Fail!Message {
    const path = try getText(req, "file", 4095, err);
    const session_z = try dupZ(session, err);
    defer rt.allocator.free(session_z);
    const path_z: ?[:0]u8 = if (path.len > 0) try dupZ(path, err) else null;
    defer if (path_z) |p| rt.allocator.free(p);
    const n = c.lock_release_strict(lt, session_z.ptr, if (path_z) |p| p.ptr else null);
    var res = okMessage();
    res.number("released", @intCast(n));
    return res;
}

// ── the NFS view (nfs.zig) ──
//
// `nfs-open` starts the agent's loopback NFS server over the bridge's root and
// returns its port; the supervisor mounts it. The view is always local: even a
// remote bridge opens it on the machine the agent runs on.

fn nfsOpen(req: ?*const Value, session: []const u8, err: *Err) Fail!Message {
    const root = try getText(req, "nfs_root", 4095, err);
    if (root.len == 0) return err.set(400, "Missing view root");
    const port = nfs.open(root, session) catch |e| switch (e) {
        error.BadRoot => return err.set(400, "Cannot export that root"),
        error.TooMany => return err.set(503, "Too many open views"),
        error.Socket, error.OutOfMemory => return err.set(500, "Cannot start the view"),
    };
    var res = okMessage();
    res.number("port", port);
    return res;
}

const Pending = struct {
    before: io.Snap,
    author: []u8,

    fn deinit(self: *Pending) void {
        self.before.deinit();
        rt.allocator.free(self.author);
    }
};

const FileState = struct {
    members: std.StringHashMapUnmanaged(void) = .empty,
    pending: ?Pending = null,

    fn deinit(self: *FileState) void {
        var it = self.members.keyIterator();
        while (it.next()) |k| rt.allocator.free(k.*);
        self.members.deinit(rt.allocator);
        if (self.pending) |*p| p.deinit();
    }

    fn insertMember(self: *FileState, session: []const u8) bool {
        if (self.members.contains(session)) return true;
        const dup = rt.allocator.dupe(u8, session) catch return false;
        self.members.put(rt.allocator, dup, {}) catch {
            rt.allocator.free(dup);
            return false;
        };
        return true;
    }

    fn removeMember(self: *FileState, session: []const u8) void {
        if (self.members.fetchRemove(session)) |kv| rt.allocator.free(kv.key);
    }

    fn hasOtherMember(self: *const FileState, session: []const u8) bool {
        var it = self.members.keyIterator();
        while (it.next()) |k| {
            if (!std.mem.eql(u8, k.*, session)) return true;
        }
        return false;
    }
};

const Proposal = struct {
    session: []u8,
    author: []u8,
    path: []u8,
    lock: c_int,
    base: io.Snap,
    range: Range,
    exists: bool,
    deleting: bool = false,
    leaf_link: bool = false,
    make_link: bool = false,
    link_dev: c.dev_t = 0,
    link_ino: c.ino_t = 0,
    persistent_until_ns: ?u64,

    fn deinit(self: *Proposal) void {
        rt.allocator.free(self.session);
        rt.allocator.free(self.author);
        rt.allocator.free(self.path);
        self.base.deinit();
    }
};

const BlockerInfo = struct {
    owner: []u8,
    range: Range,
    fn deinit(self: BlockerInfo) void {
        rt.allocator.free(self.owner);
    }
};

const Controller = struct {
    sessions: std.StringHashMapUnmanaged(u64) = .empty,
    files: std.StringHashMapUnmanaged(FileState) = .empty,
    proposals: std.StringHashMapUnmanaged(Proposal) = .empty,

    fn touchSession(self: *Controller, session: []const u8, now: u64) bool {
        if (self.sessions.getPtr(session)) |ts| {
            ts.* = now;
            return true;
        }
        const key = rt.allocator.dupe(u8, session) catch return false;
        self.sessions.put(rt.allocator, key, now) catch {
            rt.allocator.free(key);
            return false;
        };
        return true;
    }

    fn removeSession(self: *Controller, session: []const u8) void {
        if (self.sessions.fetchRemove(session)) |kv| rt.allocator.free(kv.key);
    }

    fn getOrCreateFile(self: *Controller, path: []const u8) ?*FileState {
        if (self.files.getPtr(path)) |f| return f;
        const key = rt.allocator.dupe(u8, path) catch return null;
        self.files.put(rt.allocator, key, .{}) catch {
            rt.allocator.free(key);
            return null;
        };
        return self.files.getPtr(key).?;
    }

    fn removeProposal(self: *Controller, ticket: []const u8) void {
        if (self.proposals.fetchRemove(ticket)) |kv| {
            rt.allocator.free(kv.key);
            var val = kv.value;
            val.deinit();
        }
    }

    fn findBlocker(self: *const Controller, lt: ?*Locks, session: []const u8, path: []const u8, range_in: Range) ?BlockerInfo {
        const session_z = rt.allocator.dupeSentinel(u8, session, 0) catch return null;
        defer rt.allocator.free(session_z);
        const path_z = rt.allocator.dupeSentinel(u8, path, 0) catch return null;
        defer rt.allocator.free(path_z);

        var r = range_in;
        var owner_buf: [128]u8 = @splat(0);
        const id = io.account_blocker(lt, session_z.ptr, path_z.ptr, &r, &owner_buf);
        if (id == 0) return null;

        var it = self.proposals.valueIterator();
        while (it.next()) |p| {
            if (p.lock == id) return .{ .owner = rt.allocator.dupe(u8, p.author) catch return null, .range = r };
        }
        return .{ .owner = rt.allocator.dupe(u8, std.mem.sliceTo(&owner_buf, 0)) catch return null, .range = r };
    }

    fn checkpoint(self: *Controller, path: []const u8, current: *const io.Snap, err: *Err) Fail!void {
        const file = self.files.getPtr(path) orelse return;
        const pending = &(file.pending orelse return);

        if (!(try historyEnabled(err, "History error"))) {
            pending.deinit();
            file.pending = null;
            return;
        }

        const before_valid = try plausibleSnap(path, &pending.before, err);
        const before_snap: *const io.Snap = if (before_valid) &pending.before else current;

        const path_z = try dupZ(path, err);
        defer rt.allocator.free(path_z);
        const author_z = try dupZ(pending.author, err);
        defer rt.allocator.free(author_z);

        const curr_bytes = current.toBytes(path_z.ptr) catch return err.oom();
        defer rt.allocator.free(curr_bytes);
        const before_owned = if (before_snap == current) null else (before_snap.toBytes(path_z.ptr) catch return err.oom());
        defer if (before_owned) |b| rt.allocator.free(b);
        const before_bytes = before_owned orelse curr_bytes;

        var err_buf: [512]u8 = @splat(0);
        const failed = c.history_record_account(
            path_z.ptr,
            author_z.ptr,
            "edit",
            if (before_bytes.len == 0) @ptrCast("") else @ptrCast(before_bytes.ptr),
            before_bytes.len,
            if (curr_bytes.len == 0) @ptrCast("") else @ptrCast(curr_bytes.ptr),
            curr_bytes.len,
            &err_buf,
            err_buf.len,
        );
        if (failed >= 0) {
            if (file.pending) |*p| p.deinit();
            file.pending = null;
        }
        if (failed != 0) {
            const msg = rt.allocator.dupe(u8, std.mem.sliceTo(&err_buf, 0)) catch return err.set(500, "History error");
            return err.setOwned(500, msg);
        }
    }

    fn conclude(self: *Controller, session: []const u8, lt: ?*Locks, err: *Err) Fail!void {
        var paths: std.ArrayList([]u8) = .empty;
        defer freeStrList(&paths);

        var fit = self.files.iterator();
        while (fit.next()) |entry| {
            if (entry.value_ptr.members.contains(session)) {
                const dup = rt.allocator.dupe(u8, entry.key_ptr.*) catch return err.oom();
                paths.append(rt.allocator, dup) catch {
                    rt.allocator.free(dup);
                    return err.oom();
                };
            }
        }

        var failure: ?Err = null;
        defer if (failure) |*f| f.deinit();
        for (paths.items) |path| {
            var item_err: Err = .{};
            const ok = blk: {
                var current = readTarget(path, &item_err) catch {
                    item_err.deinit();
                    break :blk true;
                };
                defer current.deinit();
                const valid = plausibleSnap(path, &current.snap, &item_err) catch break :blk false;
                if (valid) self.checkpoint(path, &current.snap, &item_err) catch break :blk false;
                break :blk true;
            };
            if (!ok) {
                if (failure) |*prev| prev.deinit();
                failure = item_err;
            } else if (self.files.getPtr(path)) |f| {
                f.removeMember(session);
            }
        }

        var pit = self.proposals.valueIterator();
        while (pit.next()) |p| {
            if (std.mem.eql(u8, p.session, session) and p.persistent_until_ns == null) {
                c.account_unlock(lt, p.lock);
            }
        }
        if (failure) |*f| {
            err.* = f.*;
            failure = null;
            return error.Fail;
        }
    }

    fn expire(self: *Controller, lt: ?*Locks) void {
        const now = nowNs();
        var pit = self.proposals.valueIterator();
        while (pit.next()) |p| {
            if (p.persistent_until_ns) |until| {
                if (now >= until) c.account_unlock(lt, p.lock);
            }
        }

        var expired: std.ArrayList([]u8) = .empty;
        defer freeStrList(&expired);
        const lease_ns: u64 = @as(u64, @intCast(config.bridge_lease_seconds)) * std.time.ns_per_s;
        var sit = self.sessions.iterator();
        while (sit.next()) |entry| {
            if (now >= entry.value_ptr.* and now - entry.value_ptr.* >= lease_ns) {
                const dup = rt.allocator.dupe(u8, entry.key_ptr.*) catch continue;
                expired.append(rt.allocator, dup) catch rt.allocator.free(dup);
            }
        }

        for (expired.items) |id| {
            // a bridge that stopped heartbeating takes its range locks, and
            // its view of the directory, with it
            _ = nfs.closeSession(id);
            if (rt.allocator.dupeSentinel(u8, id, 0)) |id_z| {
                _ = c.lock_release_strict(lt, id_z.ptr, null);
                rt.allocator.free(id_z);
            } else |_| {}
            var cerr: Err = .{};
            self.conclude(id, lt, &cerr) catch {
                cerr.deinit();
                _ = self.touchSession(id, now);
                continue;
            };
            var drop: std.ArrayList([]u8) = .empty;
            defer freeStrList(&drop);
            var has_remaining = false;
            var p_it = self.proposals.iterator();
            while (p_it.next()) |entry| {
                if (std.mem.eql(u8, entry.value_ptr.session, id)) {
                    if (liveLock(lt, entry.value_ptr.lock) == null) {
                        const dt = rt.allocator.dupe(u8, entry.key_ptr.*) catch continue;
                        drop.append(rt.allocator, dt) catch rt.allocator.free(dt);
                    } else {
                        has_remaining = true;
                    }
                }
            }
            for (drop.items) |t| self.removeProposal(t);
            if (!has_remaining) self.removeSession(id);
        }

        var drop_files: std.ArrayList([]u8) = .empty;
        defer freeStrList(&drop_files);
        var fit = self.files.iterator();
        while (fit.next()) |entry| {
            const f = entry.value_ptr;
            if (f.pending != null or f.members.count() > 0) continue;
            var has_prop = false;
            var p_it = self.proposals.valueIterator();
            while (p_it.next()) |p| {
                if (std.mem.eql(u8, p.path, entry.key_ptr.*)) {
                    has_prop = true;
                    break;
                }
            }
            if (!has_prop) {
                const dp = rt.allocator.dupe(u8, entry.key_ptr.*) catch continue;
                drop_files.append(rt.allocator, dp) catch rt.allocator.free(dp);
            }
        }
        for (drop_files.items) |p| {
            if (self.files.fetchRemove(p)) |kv| {
                rt.allocator.free(kv.key);
                var val = kv.value;
                val.deinit();
            }
        }
    }

    fn acquire(
        self: *Controller,
        session: []const u8,
        path: []const u8,
        baseline_hash: []const u8,
        author: []const u8,
        ls: u64,
        le: u64,
        ttl: u64,
        deleting: bool,
        replace_link: bool,
        make_link: bool,
        lt: ?*Locks,
        err: *Err,
    ) Fail![]u8 {
        if (ttl > 600) return err.set(400, "Persistent lease cannot exceed 600 seconds");
        if (make_link and (!replace_link or deleting)) return err.set(400, "Invalid symlink operation");
        if ((deleting or replace_link) and (ls != 1 or le != 2147483647))
            return err.set(400, "Delete and symlink operations require whole-file lock");
        if (self.proposals.count() >= 256 or (self.files.count() >= 256 and !self.files.contains(path)))
            return err.set(503, "Account coordination capacity reached");

        const path_z = try dupZ(path, err);
        defer rt.allocator.free(path_z);

        var st: c.struct_stat = undefined;
        const is_existing_link = c.lstat(path_z.ptr, &st) == 0 and io.isLnk(st.st_mode);
        var leaf_link = false;
        var link_dev: c.dev_t = 0;
        var link_ino: c.ino_t = 0;

        var current: TargetSnap = undefined;
        if (replace_link or (deleting and is_existing_link)) {
            if (!is_existing_link or io.account_safe_link(path_z.ptr) == 0)
                return err.set(400, "Expected safe existing symlink");
            var link_buf: [4096]u8 = undefined;
            const link_target = io.readSymlinkTarget(path_z.ptr, &link_buf) orelse
                return err.set(400, "Cannot read symlink target");
            const snap = io.Snap.fromBytes(link_target) catch return err.oom();
            current = .{ .snap = snap, .mode = 0o644, .exists = true };
            leaf_link = true;
            link_dev = st.st_dev;
            link_ino = st.st_ino;
        } else {
            current = try readTarget(path, err);
            if (deleting and !current.exists) {
                current.deinit();
                return err.set(400, "Delete requires existing target");
            }
        }
        errdefer current.deinit();

        if (baseline_hash.len > 0 and !std.mem.eql(u8, baseline_hash, current.snap.blake3Hex()))
            return err.set(409, "Content BLAKE3-256 differs from authoritative master");

        var r: Range = if (leaf_link)
            .{ .start = 0, .length = current.snap.len, .line_start = 1, .line_end = 2147483647 }
        else
            try computeRange(path_z.ptr, &current.snap, ls, le, err);
        if (!leaf_link) {
            current.snap.captureAncestor(path_z.ptr, @intCast(r.start), @intCast(r.length)) catch return err.oom();
        }

        const ticket = try tokenAlloc(err);
        errdefer rt.allocator.free(ticket);

        const session_z = try dupZ(session, err);
        defer rt.allocator.free(session_z);
        const author_z = try dupZ(author, err);
        defer rt.allocator.free(author_z);

        const lock_id = c.account_lock(lt, session_z.ptr, path_z.ptr, &r, author_z.ptr);
        if (lock_id < 0) {
            if (self.findBlocker(lt, session, path, r)) |b| {
                defer b.deinit();
                return err.fmt(409, "{s} holds a lock on range {d}\xe2\x80\x93{d}", .{ b.owner, b.range.line_start, b.range.line_end }, "Range locked by another agent");
            }
            return err.set(503, "Lock table capacity reached");
        }
        errdefer c.account_unlock(lt, lock_id);

        if (!leaf_link and (if (self.files.getPtr(path)) |f| f.hasOtherMember(session) else false)) {
            if (try plausibleSnap(path, &current.snap, err)) try self.checkpoint(path, &current.snap, err);
        }

        const file_state = self.getOrCreateFile(path) orelse return err.oom();
        if (!file_state.insertMember(session)) return err.oom();

        const key_ticket = rt.allocator.dupe(u8, ticket) catch return err.oom();
        errdefer rt.allocator.free(key_ticket);
        const p_session = rt.allocator.dupe(u8, session) catch return err.oom();
        errdefer rt.allocator.free(p_session);
        const p_author = rt.allocator.dupe(u8, author) catch return err.oom();
        errdefer rt.allocator.free(p_author);
        const p_path = rt.allocator.dupe(u8, path) catch return err.oom();
        errdefer rt.allocator.free(p_path);

        self.proposals.put(rt.allocator, key_ticket, .{
            .session = p_session,
            .author = p_author,
            .path = p_path,
            .lock = lock_id,
            .base = current.snap,
            .range = r,
            .exists = current.exists,
            .deleting = deleting,
            .leaf_link = leaf_link,
            .make_link = make_link,
            .link_dev = link_dev,
            .link_ino = link_ino,
            .persistent_until_ns = if (ttl > 0) nowNs() + ttl * std.time.ns_per_s else null,
        }) catch return err.oom();
        return ticket;
    }

    fn proposalResponse(self: *const Controller, ticket: []const u8, include_content: bool, err: *Err) Fail!Message {
        const p = self.proposals.getPtr(ticket).?;
        var result = okMessage();
        errdefer result.deinit();
        result.text("ticket", ticket);
        result.text("blake3", p.base.blake3Hex());
        if (include_content) {
            if (p.base.data) |d| {
                result.bytes("content", d);
            } else {
                const path_z = try dupZ(p.path, err);
                defer rt.allocator.free(path_z);
                const bytes = p.base.toBytes(path_z.ptr) catch return err.oom();
                defer rt.allocator.free(bytes);
                result.bytes("content", bytes);
            }
        } else {
            result.number("unchanged", 1);
        }
        result.number("start", p.range.start);
        result.number("length", p.range.length);
        result.number("splice", 1);
        return result;
    }

    fn handleDiff(self: *const Controller, req: ?*const Value, session: []const u8, err: *Err) Fail!Message {
        const ticket = try getText(req, "ticket", 48, err);
        const p = self.proposals.getPtr(ticket) orelse return err.set(409, "Unknown ticket");
        if (!std.mem.eql(u8, p.session, session)) return err.set(409, "Unknown ticket");

        const p_start: usize = @intCast(p.range.start);
        const p_len: usize = @intCast(p.range.length);
        if (p_start > p.base.len or p_len > p.base.len - p_start) return err.set(409, "Invalid staged range");

        var fd: c_int = -1;
        if (p.base.data == null) {
            const path_z = try dupZ(p.path, err);
            defer rt.allocator.free(path_z);
            fd = c.open(path_z.ptr, c.O_RDONLY | c.O_NOFOLLOW);
            if (fd < 0) return err.set(409, "Cannot read baseline master");
            var st: c.struct_stat = undefined;
            if (c.fstat(fd, &st) != 0 or st.st_size < 0 or @as(usize, @intCast(st.st_size)) != p.base.len) {
                _ = c.close(fd);
                return err.set(409, "Master changed since staging");
            }
        }
        defer if (fd >= 0) {
            _ = c.close(fd);
        };

        var result = okMessage();
        errdefer result.deinit();

        var p_lo = std.math.cast(usize, getNumber(req, "p_lo")) orelse 0;
        var p_hi = std.math.cast(usize, getNumber(req, "p_hi")) orelse 0;
        var s_lo = std.math.cast(usize, getNumber(req, "s_lo")) orelse 0;
        var s_hi = std.math.cast(usize, getNumber(req, "s_hi")) orelse 0;

        if (getNumber(req, "want_bounds") != 0) {
            result.number("start", p_start);
            result.number("length", p_len);
            result.number("base_len", p.base.len);
            result.number("splice", 1);

            var pre_sha: [16]u8 = undefined;
            var suf_sha: [16]u8 = undefined;
            const suffix = p.base.len - p_start - p_len;
            if (p.base.data) |d| {
                io.hashBytes16(d[0..p_start], &pre_sha);
                io.hashBytes16(d[p_start + p_len ..], &suf_sha);
            } else {
                if (!io.hashFdRange16(fd, 0, p_start, &pre_sha) or
                    !io.hashFdRange16(fd, p_start + p_len, suffix, &suf_sha))
                    return err.set(500, "Cannot hash baseline");
            }
            result.bytes("prefix_sha", &pre_sha);
            result.bytes("suffix_sha", &suf_sha);

            if (p_hi == 0) {
                const edited_len = std.math.cast(usize, getNumber(req, "edited_len")) orelse 0;
                if (edited_len >= p_start + suffix) {
                    const min_len = @min(p_len, edited_len - p_start - suffix);
                    if (min_len > 1024) {
                        p_lo = 0;
                        p_hi = min_len;
                        s_lo = 0;
                        s_hi = min_len;
                    }
                }
            }
        }

        const range_data: ?[]const u8 = if (p.base.data) |d| d[p_start .. p_start + p_len] else p.base.ancestor;
        const range_off: usize = if (range_data != null) 0 else p_start;
        var p_buf: [io.hash_chunks * 16]u8 = undefined;
        var s_buf: [io.hash_chunks * 16]u8 = undefined;
        if (p_hi > p_lo and p_hi <= p_len) {
            const ph = io.computeChunkHashes(range_data, fd, range_off, p_len, p_lo, p_hi, false, &p_buf) orelse
                return err.set(500, "Cannot hash prefix window");
            result.bytes("p_hashes", ph);
        }
        if (s_hi > s_lo and s_hi <= p_len) {
            const sh = io.computeChunkHashes(range_data, fd, range_off, p_len, s_lo, s_hi, true, &s_buf) orelse
                return err.set(500, "Cannot hash suffix window");
            result.bytes("s_hashes", sh);
        }
        return result;
    }

    fn publishLockActivity(self: *const Controller, lt: ?*Locks, path: []const u8, session: []const u8, author: []const u8, ls: u64, le: u64, result_str: []const u8, detail: ?[]const u8) void {
        var out: std.Io.Writer.Allocating = .init(rt.allocator);
        defer out.deinit();
        const w = &out.writer;
        var tok_buf: [48]u8 = undefined;
        const tok_slice: []const u8 = if (activity.generateTokenBuf(&tok_buf)) &tok_buf else "";

        writeJsonKv(w, "{\"id\":", tok_slice) catch return;
        writeJsonKv(w, ",\"kind\":\"lock\",\"file\":", path) catch return;
        writeJsonKv(w, ",\"agent\":", session) catch return;
        writeJsonKv(w, ",\"author\":", author) catch return;
        w.print(",\"line_start\":{d},\"line_end\":{d},\"timestamp\":{d}", .{ ls, le, activity.unixSeconds() }) catch return;
        writeJsonKv(w, ",\"result\":", result_str) catch return;

        if (detail) |d| {
            writeJsonKv(w, ",\"detail\":", d) catch return;
            var tmp_err: Err = .{};
            if (readTarget(path, &tmp_err)) |curr_val| {
                var cv = curr_val;
                defer cv.deinit();
                if (rt.allocator.dupeSentinel(u8, path, 0)) |pz| {
                    defer rt.allocator.free(pz);
                    if (computeRange(pz.ptr, &cv.snap, ls, le, &tmp_err)) |requested| {
                        if (self.findBlocker(lt, session, path, requested)) |b| {
                            defer b.deinit();
                            writeJsonKv(w, ",\"conflict_agent\":", b.owner) catch return;
                            w.print(",\"conflict_line_start\":{d},\"conflict_line_end\":{d}", .{ b.range.line_start, b.range.line_end }) catch return;
                        }
                    } else |_| tmp_err.deinit();
                } else |_| {}
            } else |_| tmp_err.deinit();
        }
        w.writeByte('}') catch return;
        activity.publishJson(out.written());
    }

    fn recordImmediateHistory(path_z: [*:0]const u8, author_z: [*:0]const u8, op_z: [*:0]const u8, before: []const u8, after: []const u8, result: *Message) void {
        var err_buf: [512]u8 = @splat(0);
        if (c.history_enabled(&err_buf, err_buf.len) == 0) return;
        if (c.history_record_account(
            path_z,
            author_z,
            op_z,
            if (before.len == 0) @ptrCast("") else @ptrCast(before.ptr),
            before.len,
            if (after.len == 0) @ptrCast("") else @ptrCast(after.ptr),
            after.len,
            &err_buf,
            err_buf.len,
        ) != 0) {
            result.text("historyError", std.mem.sliceTo(&err_buf, 0));
            result.number("committed", 1);
        }
    }

    fn request(self: *Controller, req: ?*const Value, lt: ?*Locks, err: *Err) Fail!Message {
        const operation = try getText(req, "operation", 32, err);
        const session = try getText(req, "session", 95, err);
        if (session.len == 0) return err.set(400, "Invalid session");
        for (session) |b| {
            if (!(std.ascii.isAlphanumeric(b) or b == '-' or b == '_' or b == ':'))
                return err.set(400, "Invalid session");
        }
        if (self.sessions.count() >= 128 and !self.sessions.contains(session))
            return err.set(503, "Session capacity reached");
        if (!self.touchSession(session, nowNs())) return err.oom();

        if (std.mem.eql(u8, operation, "activity")) {
            const raw = try getRawSlice(req, "event", 16384, err);
            const root = try getText(req, "activity_root", 4095, err);
            switch (activity.validateToolEvent(rt.allocator, raw, root)) {
                .ok => |event_json| {
                    defer rt.allocator.free(event_json);
                    activity.publishJson(event_json);
                    return okMessage();
                },
                .err => |e| return err.set(e.status, e.message),
            }
        }
        if (std.mem.eql(u8, operation, "heartbeat")) return okMessage();
        if (std.mem.eql(u8, operation, "range-lock")) return rangeLock(req, session, lt, err);
        if (std.mem.eql(u8, operation, "range-renew")) return rangeRenew(req, session, lt, err);
        if (std.mem.eql(u8, operation, "range-release")) return rangeRelease(req, session, lt, err);
        if (std.mem.eql(u8, operation, "nfs-open")) return nfsOpen(req, session, err);
        if (std.mem.eql(u8, operation, "nfs-close")) {
            _ = nfs.closeSession(session);
            return okMessage();
        }
        if (std.mem.eql(u8, operation, "diff")) return self.handleDiff(req, session, err);
        if (std.mem.eql(u8, operation, "conclude")) {
            try self.conclude(session, lt, err);
            return okMessage();
        }

        const author = try getText(req, "author", 32, err);
        if (!std.mem.eql(u8, operation, "release")) {
            const author_z = try dupZ(author, err);
            defer rt.allocator.free(author_z);
            if (c.history_author_valid(author_z.ptr) == 0)
                return err.set(400, "Author is required (1-32 bytes, no control characters)");
        }

        if (std.mem.eql(u8, operation, "mkdir")) {
            const path = try getText(req, "file", 4095, err);
            if (!std.mem.startsWith(u8, path, "/")) return err.set(400, "Expected canonical absolute path");
            const path_z = try dupZ(path, err);
            defer rt.allocator.free(path_z);
            const author_z = try dupZ(author, err);
            defer rt.allocator.free(author_z);
            var st: c.struct_stat = undefined;
            if (account_safe(path_z.ptr) == 0 or c.lstat(path_z.ptr, &st) == 0 or rt.errnoVal() != c.ENOENT)
                return err.set(409, "Cannot create directory: parent must be safe and destination absent");
            _ = try historyEnabled(err, "Invalid alock.toml");
            if (c.history_flush(path_z.ptr) != 0 or c.mkdir(path_z.ptr, 0o755) != 0)
                return err.set(500, "Cannot create directory");
            var res = okMessage();
            recordImmediateHistory(path_z.ptr, author_z.ptr, "mkdir", "", "directory\n", &res);
            return res;
        }

        if (std.mem.eql(u8, operation, "lock")) {
            const path = try getText(req, "file", 4095, err);
            if (!std.mem.startsWith(u8, path, "/")) return err.set(400, "Expected canonical absolute path");
            const sha = try getText(req, "blake3", 64, err);
            if (getNumber(req, "remote") != 0 and sha.len == 0)
                return err.set(400, "Remote locks require content BLAKE3-256");

            const concurrent = if (self.files.getPtr(path)) |f| f.hasOtherMember(session) else false;
            const ls = getNumber(req, "line_start");
            const le = getNumber(req, "line_end");
            const ttl = getNumber(req, "persistent_seconds");
            const deleting = getNumber(req, "delete") != 0;
            const replace_link = getNumber(req, "replace_symlink") != 0;
            const make_link = getNumber(req, "make_symlink") != 0;

            var acq_err: Err = .{};
            if (self.acquire(session, path, sha, author, ls, le, ttl, deleting, replace_link, make_link, lt, &acq_err)) |ticket| {
                defer rt.allocator.free(ticket);
                const response = try self.proposalResponse(ticket, true, err);
                self.publishLockActivity(lt, path, session, author, ls, le, if (concurrent) "shared" else "granted", null);
                return response;
            } else |_| {
                defer acq_err.deinit();
                const res_str: []const u8 = if (std.mem.indexOf(u8, acq_err.message, " holds a lock on range ") != null) "conflict" else "rejected";
                const response = errorMessage(acq_err.status, acq_err.message);
                self.publishLockActivity(lt, path, session, author, ls, le, res_str, acq_err.message);
                return response;
            }
        }

        const ticket = try getText(req, "ticket", 48, err);
        const p_ptr = self.proposals.getPtr(ticket) orelse return err.set(409, "Unknown ticket");
        if (!std.mem.eql(u8, p_ptr.session, session)) return err.set(409, "Unknown ticket");

        if (std.mem.eql(u8, operation, "release")) {
            c.account_unlock(lt, p_ptr.lock);
            self.removeProposal(ticket);
            return okMessage();
        }
        if (!std.mem.eql(u8, operation, "commit")) return err.set(400, "Unknown operation");

        const req_delete = getNumber(req, "delete") != 0;
        if (req_delete != p_ptr.deleting) return err.set(400, "Commit mode does not match staged operation");

        const path = rt.allocator.dupe(u8, p_ptr.path) catch return err.oom();
        defer rt.allocator.free(path);
        const path_z = try dupZ(path, err);
        defer rt.allocator.free(path_z);
        const session_z = try dupZ(session, err);
        defer rt.allocator.free(session_z);
        const author_z = try dupZ(author, err);
        defer rt.allocator.free(author_z);

        // Delete & symlink commits.
        if (p_ptr.deleting or p_ptr.leaf_link) {
            if (liveLock(lt, p_ptr.lock) == null) return err.set(409, "Lock expired");
            var before_bytes: []u8 = undefined;
            if (p_ptr.leaf_link) {
                var st: c.struct_stat = undefined;
                var link_buf: [4096]u8 = undefined;
                if (io.account_safe_link(path_z.ptr) == 0 or c.lstat(path_z.ptr, &st) != 0 or
                    !io.isLnk(st.st_mode) or st.st_dev != p_ptr.link_dev or st.st_ino != p_ptr.link_ino)
                    return err.set(409, "Symlink changed since staging");
                const cur_link = io.readSymlinkTarget(path_z.ptr, &link_buf) orelse return err.set(409, "Symlink changed since staging");
                if (!std.mem.eql(u8, cur_link, p_ptr.base.data.?)) return err.set(409, "Symlink changed since staging");
                before_bytes = rt.allocator.dupe(u8, cur_link) catch return err.oom();
            } else {
                var cur = try readTarget(path, err);
                defer cur.deinit();
                if (!cur.exists or !std.mem.eql(u8, cur.snap.blake3Hex(), p_ptr.base.blake3Hex()))
                    return err.set(409, "Target changed since staging");
                before_bytes = cur.snap.toBytes(path_z.ptr) catch return err.oom();
            }
            defer rt.allocator.free(before_bytes);

            _ = try historyEnabled(err, "Invalid alock.toml");

            var res = okMessage();
            errdefer res.deinit();

            if (p_ptr.deleting) {
                if (c.unlink(path_z.ptr) != 0) return err.set(500, "Cannot delete target");
                notifyEdit(path_z.ptr, session_z.ptr, 1, p_ptr.range.line_end, author_z.ptr, before_bytes, "");
                recordImmediateHistory(path_z.ptr, author_z.ptr, "delete", before_bytes, "", &res);
            } else {
                const rep = try proposalReplacement(req, before_bytes, err);
                defer rt.allocator.free(rep);
                if (p_ptr.make_link) {
                    io.replaceSymlink(path, path_z.ptr, rep) catch |e| return switch (e) {
                        error.InvalidTarget => err.set(400, "Symlink proposal must contain only a nonempty link target, without newline or NUL"),
                        error.PathTooLong => err.set(500, "Path too long"),
                        error.CreateFailed => err.set(500, "Cannot create symlink proposal"),
                        error.ReplaceFailed => err.set(500, "Cannot replace symlink"),
                    };
                    notifyEdit(path_z.ptr, session_z.ptr, 1, p_ptr.range.line_end, author_z.ptr, before_bytes, rep);
                    recordImmediateHistory(path_z.ptr, author_z.ptr, "symlink", before_bytes, rep, &res);
                } else {
                    var temp: [4096]u8 = undefined;
                    var w_bytes: usize = 0;
                    var w_cloned: c_int = 0;
                    const empty_snap = io.Snap.view("");
                    if (!empty_snap.buildSplicedTemp(null, path, 0, 0, rep, 0o644, &temp, &w_bytes, &w_cloned))
                        return err.set(500, "Cannot publish master");
                    errdefer _ = c.unlink(&temp);
                    try checkSyntaxFile(path_z.ptr, @ptrCast(&temp), err);
                    if (c.rename(&temp, path_z.ptr) != 0) return err.set(500, "Cannot replace symlink");
                    notifyEdit(path_z.ptr, session_z.ptr, 1, p_ptr.range.line_end, author_z.ptr, before_bytes, rep);
                    recordImmediateHistory(path_z.ptr, author_z.ptr, "edit", before_bytes, rep, &res);
                }
            }
            c.account_unlock(lt, p_ptr.lock);
            self.removeProposal(ticket);
            res.number("unchanged", 1);
            return res;
        }

        var current = try readTarget(path, err);
        var current_owned = true;
        defer if (current_owned) current.deinit();

        if (current.exists != p_ptr.exists) return err.set(409, "Master existence changed");

        if (liveLock(lt, p_ptr.lock) == null) {
            if (!std.mem.eql(u8, current.snap.blake3Hex(), p_ptr.base.blake3Hex()))
                return err.set(409, "Lock expired or unclaimed and head changed");
            const r = p_ptr.range;
            const renewed_ticket = try self.acquire(session, path, current.snap.blake3Hex(), author, r.line_start, r.line_end, 0, false, false, false, lt, err);
            defer rt.allocator.free(renewed_ticket);
            const removed = self.proposals.fetchRemove(renewed_ticket).?;
            rt.allocator.free(removed.key);
            var new_prop = removed.value;
            const renewed_lock = new_prop.lock;
            new_prop.deinit();
            const p_mut = self.proposals.getPtr(ticket).?;
            p_mut.lock = renewed_lock;
            p_mut.persistent_until_ns = null;
        }

        const p = self.proposals.getPtr(ticket).?;
        const live_range = liveLock(lt, p.lock) orelse return err.set(409, "Lock renewal failed");
        const start: usize = @intCast(live_range.start);
        const length: usize = @intCast(live_range.length);
        const p_start: usize = @intCast(p.range.start);
        const p_len: usize = @intCast(p.range.length);
        if (p_start > p.base.len or p_len > p.base.len - p_start) return err.set(409, "Invalid staged range");
        if (start > current.snap.len or length > current.snap.len - start)
            return err.set(409, "Live lock range is outside master; restage required");

        const req_splice = getNumber(req, "splice");
        if (req_splice > 1) return err.set(400, "Unsupported splice format");
        const clean_client = std.mem.eql(u8, current.snap.blake3Hex(), p.base.blake3Hex()) and
            start == p_start and length == p_len;

        var owned_rep: ?[]u8 = null;
        defer if (owned_rep) |r| rt.allocator.free(r);
        var splice_start: usize = start;
        var splice_len: usize = length;
        var splice_rep: []const u8 = "";
        var new_range_len: usize = 0;

        if (clean_client and req_splice == 1) {
            const rep = try getRawSlice(req, "replacement", contentLimit(), err);
            const es = std.math.cast(usize, getNumber(req, "edit_start")) orelse std.math.maxInt(usize);
            const el = std.math.cast(usize, getNumber(req, "edit_length")) orelse std.math.maxInt(usize);
            if (es > length or el > length - es) return err.set(400, "Splice extends outside staged range");
            if (current.snap.len - el + rep.len > contentLimit()) return err.set(413, "Result exceeds 128 MiB");
            splice_start = start + es;
            splice_len = el;
            splice_rep = rep;
            new_range_len = length - el + rep.len;
        } else {
            const ancestor_slice: []const u8 = if (p.base.data) |d|
                d[p_start .. p_start + p_len]
            else if (p.base.ancestor) |a|
                a
            else
                return err.set(409, "Master changed since staging");

            const current_range = current.snap.readSlice(path_z.ptr, start, length) catch return err.oom();
            defer rt.allocator.free(current_range);
            const raw_rep = try proposalReplacement(req, ancestor_slice, err);
            defer rt.allocator.free(raw_rep);
            const merged = try mergeRange(ancestor_slice, raw_rep, current_range, err);
            owned_rep = merged;
            if (current.snap.len - length + merged.len > contentLimit()) return err.set(413, "Result exceeds 128 MiB");
            splice_rep = merged;
            new_range_len = merged.len;
        }

        const hist_enabled = try historyEnabled(err, "Invalid alock.toml");

        var temp: [4096]u8 = undefined;
        var written: usize = 0;
        var cloned: c_int = 0;
        if (!current.snap.buildSplicedTemp(
            if (current.exists) path_z.ptr else null,
            path,
            splice_start,
            splice_len,
            splice_rep,
            current.mode,
            &temp,
            &written,
            &cloned,
        )) return err.set(500, "Cannot publish master");
        var temp_active = true;
        defer if (temp_active) {
            _ = c.unlink(&temp);
        };

        try checkSyntaxFile(path_z.ptr, @ptrCast(&temp), err);

        const old_nl = current.snap.countNewlines(path_z.ptr, splice_start, splice_len) catch return err.set(500, "Cannot read target");
        const notify_before = current.snap.readSlice(path_z.ptr, splice_start, @min(splice_len, 65536)) catch null;
        defer if (notify_before) |nb| rt.allocator.free(nb);

        // Only materialize `before` bytes if nab history is enabled and we haven't captured pending yet.
        const file_state = self.getOrCreateFile(path) orelse return err.oom();
        if (hist_enabled and file_state.pending == null and current.snap.data == null) {
            current.snap.data = current.snap.toBytes(path_z.ptr) catch return err.oom();
        }

        temp_active = false;
        if (!io.publishTemp(@ptrCast(&temp), path_z.ptr, current.exists)) return err.set(500, "Cannot publish master");

        const new_nl = std.mem.count(u8, splice_rep, "\n");
        const line_delta: i64 = @as(i64, @intCast(new_nl)) - @as(i64, @intCast(old_nl));

        const lock_id = p.lock;
        c.account_adjust(lt, lock_id, path_z.ptr, new_range_len, line_delta);
        const new_range = liveLock(lt, lock_id).?;

        notifyEdit(path_z.ptr, session_z.ptr, new_range.line_start, new_range.line_end, author_z.ptr, notify_before orelse "", splice_rep[0..@min(splice_rep.len, 65536)]);

        var dummy_mode: c_uint = 0;
        var dummy_exists = false;
        var updated_snap = io.Snap.fromPath(path_z.ptr, &dummy_mode, &dummy_exists) catch return err.set(500, "Cannot read published master");
        var updated_owned = true;
        defer if (updated_owned) updated_snap.deinit();
        updated_snap.captureAncestor(path_z.ptr, @intCast(new_range.start), @intCast(new_range.length)) catch return err.oom();

        _ = file_state.insertMember(session);
        if (hist_enabled) {
            const pend_author = rt.allocator.dupe(u8, author) catch return err.oom();
            if (file_state.pending == null) {
                file_state.pending = .{ .before = current.snap, .author = pend_author };
                current_owned = false;
            } else {
                rt.allocator.free(file_state.pending.?.author);
                file_state.pending.?.author = pend_author;
            }
        }

        var history_err: ?Err = null;
        defer if (history_err) |*he| he.deinit();
        if (file_state.hasOtherMember(session)) {
            var herr: Err = .{};
            self.checkpoint(path, &updated_snap, &herr) catch {
                history_err = herr;
            };
        }

        const p_final = self.proposals.getPtr(ticket).?;
        p_final.base.deinit();
        p_final.base = updated_snap;
        updated_owned = false;
        p_final.range = new_range;
        p_final.exists = true;

        const include_content = !(clean_client and getNumber(req, "compact_reply") == 1);
        var result = try self.proposalResponse(ticket, include_content, err);
        result.number("bytes_written", written);
        result.number("cloned", if (cloned != 0) 1 else 0);
        if (history_err) |he| {
            result.text("historyError", he.message);
            result.number("committed", 1);
        }
        return result;
    }

    fn saveRemotePending(self: *const Controller, req: ?*const Value, result: *Message) void {
        var tmp_err: Err = .{};
        defer tmp_err.deinit();
        const op = getText(req, "operation", 32, &tmp_err) catch return;
        if (!std.mem.eql(u8, op, "commit")) return;
        const ticket = getText(req, "ticket", 48, &tmp_err) catch return;
        const session = getText(req, "session", 95, &tmp_err) catch return;
        const p = self.proposals.getPtr(ticket) orelse return;
        if (!std.mem.eql(u8, p.session, session) or p.deleting) return;

        const p_start: usize = @intCast(p.range.start);
        const p_len: usize = @intCast(p.range.length);
        if (p_start > p.base.len or p_len > p.base.len - p_start) return;

        const rep_raw = getRawSlice(req, "replacement", contentLimit(), &tmp_err) catch return;
        const splice_mode = getNumber(req, "splice");
        var sp_start = p_start;
        var sp_len = p_len;
        if (splice_mode == 1) {
            const es = std.math.cast(usize, getNumber(req, "edit_start")) orelse return;
            const el = std.math.cast(usize, getNumber(req, "edit_length")) orelse return;
            if (es > p_len or el > p_len - es) return;
            sp_start = p_start + es;
            sp_len = el;
        } else if (splice_mode != 0) return;
        if (p.base.len - sp_len + rep_raw.len > contentLimit()) return;

        const suffix = tokenAlloc(&tmp_err) catch return;
        defer rt.allocator.free(suffix);
        const pending_z = std.fmt.allocPrintSentinel(rt.allocator, "{s}.pending-{s}", .{ p.path, suffix }, 0) catch return;
        defer rt.allocator.free(pending_z);
        const src_z = rt.allocator.dupeSentinel(u8, p.path, 0) catch return;
        defer rt.allocator.free(src_z);

        var temp: [4096]u8 = undefined;
        var written: usize = 0;
        var cloned: c_int = 0;
        const ok = p.base.buildSplicedTemp(if (p.base.data == null) src_z.ptr else null, p.path, sp_start, sp_len, rep_raw, 0o600, &temp, &written, &cloned) and
            io.publishTemp(@ptrCast(&temp), pending_z.ptr, false);
        if (ok) result.text("pending", pending_z) else result.text("pendingError", "Could not save remote pending proposal");
    }
};

var controller_mutex: activity.Mutex = .{};
var controller_state: Controller = .{};

pub export fn account_request(req: ?*Value, lt: ?*Locks) callconv(.c) ?*Value {
    controller_mutex.lock();
    defer controller_mutex.unlock();

    controller_state.expire(lt);

    var err: Err = .{};
    if (controller_state.request(req, lt, &err)) |m_val| {
        var m = m_val;
        return m.intoRaw();
    } else |_| {
        defer err.deinit();
        var result = errorMessage(err.status, err.message);
        if (getNumber(req, "remote") != 0) controller_state.saveRemotePending(req, &result);
        return result.intoRaw();
    }
}

pub export fn account_expire(lt: ?*Locks) callconv(.c) void {
    controller_mutex.lock();
    defer controller_mutex.unlock();
    controller_state.expire(lt);
}

pub export fn account_active() callconv(.c) c_int {
    controller_mutex.lock();
    defer controller_mutex.unlock();
    return if (controller_state.sessions.count() > 0) 1 else 0;
}
