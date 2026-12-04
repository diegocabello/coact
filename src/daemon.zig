const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const config = @import("config.zig");
const io = @import("account_io.zig");
const account = @import("account.zig");
const nfs = @import("nfs.zig");

const Value = c.DtobValue;
const Message = account.Message;

const EXPIRE_INTERVAL_MS: i64 = 30000;
const SSIZE_MAX_USIZE: usize = @intCast(std.math.maxInt(isize));
const startup_lock_path: [:0]const u8 = config.alock_sock_dir ++ "/startup.lock";

var event_agent_name: [128]u8 = @splat(0);
var lt: c.LockTable = std.mem.zeroes(c.LockTable);
var current_turn: [c.TURN_ID_SIZE]u8 = @splat(0);
var daemon_file: [4096]u8 = @splat(0);
var daemon_sock: [4096]u8 = @splat(0);

fn zSlice(buf: []const u8) []const u8 {
    return std.mem.sliceTo(buf, 0);
}

fn reqStr(req: ?*const Value, key: [*:0]const u8, buf: []u8) []const u8 {
    buf[0] = 0;
    _ = c.dtob_kvset_str(req, key, buf.ptr, buf.len);
    return zSlice(buf);
}

fn okResp() Message {
    var m = Message.init();
    m.number("ok", 1);
    return m;
}

fn errResp(msg: []const u8) ?*Value {
    var m = Message.init();
    m.number("ok", 0);
    m.text("error", msg);
    return m.intoRaw();
}

fn putLockFields(m: *Message, l: *const c.Lock) void {
    m.int("lock", l.id);
    m.number("line_start", l.line_start);
    m.number("line_end", l.line_end);
    m.int("byte_start", l.byte_start);
    m.number("length", l.length);
}

fn makeOkLock(l: *const c.Lock) Message {
    var m = okResp();
    putLockFields(&m, l);
    return m;
}

fn makeOkEdit(l: *const c.Lock, edit_ls: u32, new_newlines: usize) Message {
    var m = makeOkLock(l);
    m.number("edit_line_start", edit_ls);
    const delta: u32 = if (new_newlines > 0) @truncate(new_newlines - 1) else 0;
    m.number("edit_line_end", edit_ls +% delta);
    return m;
}

fn eventAgent(req: ?*const Value, fallback: [*:0]const u8) [*:0]const u8 {
    return if (reqStr(req, "display_agent", &event_agent_name).len != 0) @ptrCast(&event_agent_name) else fallback;
}

fn awatchNotify(
    agent: [*:0]const u8,
    author: [*:0]const u8,
    file: [*:0]const u8,
    line_start: u32,
    line_end: u32,
    old_data: []const u8,
    new_data: []const u8,
) void {
    const changed_lines: u32 = @truncate(std.mem.count(u8, new_data, "\n"));
    const end_line: u32 = line_start +% (if (changed_lines != 0) changed_lines - 1 else 0);
    c.events_change(file, line_start, end_line, agent, author);
    c.activity_edit(
        file,
        agent,
        author,
        line_start,
        line_end,
        if (old_data.len == 0) @ptrCast("") else @ptrCast(old_data.ptr),
        old_data.len,
        if (new_data.len == 0) @ptrCast("") else @ptrCast(new_data.ptr),
        new_data.len,
    );
}

fn awatchLockNotify(
    agent: [*:0]const u8,
    file: [*:0]const u8,
    line_start: u32,
    line_end: u32,
    result: [*:0]const u8,
    conflict_agent: ?[*:0]const u8,
) void {
    c.activity_lock(
        file,
        agent,
        line_start,
        line_end,
        result,
        if (conflict_agent) |ca| lockDisplayAgent(ca) else null,
        null,
    );
}

export fn account_notify(
    file: [*c]const u8,
    session: [*c]const u8,
    start: u32,
    end: u32,
    author: [*c]const u8,
    before: ?*const anyopaque,
    before_size: usize,
    after: ?*const anyopaque,
    after_size: usize,
) void {
    const old_slice: []const u8 = if (before != null and before_size > 0) @as([*]const u8, @ptrCast(before.?))[0..before_size] else "";
    const new_slice: []const u8 = if (after != null and after_size > 0) @as([*]const u8, @ptrCast(after.?))[0..after_size] else "";
    awatchNotify(@ptrCast(session), @ptrCast(author), @ptrCast(file), start, end, old_slice, new_slice);
}

fn lockReleased(lock: [*c]const c.Lock) callconv(.c) void {
    c.activity_release(&lock.*.file[0], &lock.*.agent[0], &lock.*.display_agent[0], lock.*.line_start, lock.*.line_end);
}

fn recordHistoryInto(
    resp: *Message,
    file: [*:0]const u8,
    author: [*:0]const u8,
    operation: [*:0]const u8,
    before: []const u8,
    after: []const u8,
) void {
    var err_buf: [512]u8 = @splat(0);
    if (c.history_record_turn(
        &current_turn,
        c.turn_defer(&current_turn, file),
        file,
        author,
        operation,
        if (before.len == 0) @ptrCast("") else @ptrCast(before.ptr),
        before.len,
        if (after.len == 0) @ptrCast("") else @ptrCast(after.ptr),
        after.len,
        &err_buf,
        err_buf.len,
    ) != 0) {
        resp.text("historyError", zSlice(&err_buf));
    }
}

fn checkAuthorAndHistory(req: ?*const Value, author_buf: *[128]u8) ?*Value {
    _ = reqStr(req, "author", author_buf);
    if (c.history_author_valid(author_buf) == 0)
        return errResp("--author is required (1-32 bytes, no control characters)");
    var err_buf: [512]u8 = @splat(0);
    rt.copyStrZ(&err_buf, "Invalid alock.toml");
    if (c.history_enabled(&err_buf, err_buf.len) < 0)
        return errResp(zSlice(&err_buf));
    return null;
}

fn conflictResponse(held: [*c]const c.Lock, display: [*:0]const u8, file: [*:0]const u8, start: u32, end: u32) ?*Value {
    if (held == null) return errResp("Lock table capacity reached");
    const owner = lockDisplayAgent(@ptrCast(&held.*.agent[0]));
    var message: [256]u8 = @splat(0);
    const msg = rt.bufPrintZ(&message, "{s} holds a lock on range {d}\xe2\x80\x93{d}", .{
        std.mem.span(owner), held.*.line_start, held.*.line_end,
    }) catch "Lock conflict";
    c.activity_lock(file, display, start, end, "conflict", owner, msg.ptr);
    return errResp(msg);
}

/// All accepted edits use this single atomic splice/notify/adjust path.
fn applyEdit(
    lock: *c.Lock,
    current: []const u8,
    start: usize,
    length: usize,
    content: []const u8,
    mode: c.mode_t,
    ls: u32,
    le: u32,
    create: bool,
    author: [*:0]const u8,
    display_agent: [*:0]const u8,
) ?*Value {
    if (start > current.len or length > current.len - start)
        return errResp("edit range is outside the current file");
    var temp: [4096]u8 = undefined;
    const temp_z = rt.bufPrintZ(&temp, "{s}.alock-XXXXXX", .{zSlice(&daemon_file)}) catch
        return errResp("target path too long");
    var written: usize = 0;
    var cloned: c_int = 0;
    if (!io.buildReplacementTemp(
        temp_z,
        if (create) null else @ptrCast(&daemon_file),
        current,
        start,
        length,
        content,
        mode,
        &written,
        &cloned,
    ) or !io.publishTemp(temp_z.ptr, @ptrCast(&daemon_file), !create)) {
        return errResp("cannot commit replacement file");
    }

    const old_lines = std.mem.count(u8, current[start .. start + length], "\n");
    const new_lines = std.mem.count(u8, content, "\n");
    awatchNotify(display_agent, author, @ptrCast(&daemon_file), ls, le, current[start .. start + length], content);
    const byte_delta: isize = @as(isize, @intCast(content.len)) - @as(isize, @intCast(length));
    c.lock_adjust(&lt, &daemon_file, @intCast(start), byte_delta);
    c.lock_adjust_lines(&lt, &daemon_file, le, @as(isize, @intCast(new_lines)) - @as(isize, @intCast(old_lines)));

    var resp = makeOkEdit(lock, ls, new_lines);
    resp.number("bytes_written", written);
    resp.number("cloned", @intCast(cloned));

    var cfg_err: [512]u8 = @splat(0);
    if (c.history_enabled(&cfg_err, cfg_err.len) == 0) return resp.intoRaw();

    const updated_size = current.len - length + content.len;
    if (rt.allocator.alloc(u8, updated_size)) |updated| {
        defer rt.allocator.free(updated);
        @memcpy(updated[0..start], current[0..start]);
        @memcpy(updated[start .. start + content.len], content);
        @memcpy(updated[start + content.len ..], current[start + length ..]);
        recordHistoryInto(&resp, @ptrCast(&daemon_file), author, if (create) "create" else "edit", current, updated);
    } else |_| {
        resp.text("historyError", "File changed but cannot allocate nab snapshot");
    }
    return resp.intoRaw();
}

fn findOwnedStage(req: ?*const Value) ?struct { stage: *Stage, lock: *c.Lock } {
    var agent_buf: [128]u8 = @splat(0);
    var path_buf: [4096]u8 = @splat(0);
    const agent = reqStr(req, "agent", &agent_buf);
    const path = reqStr(req, "stage", &path_buf);

    var s_opt: ?*Stage = null;
    for (&stages) |*slot| {
        if (slot.id != 0 and std.mem.eql(u8, zSlice(&slot.path), path)) s_opt = slot;
    }
    const s = s_opt orelse return null;
    const l_ptr = c.lock_find(&lt, s.id);
    if (l_ptr == null or !std.mem.eql(u8, zSlice(l_ptr.*.agent[0..]), agent) or
        !std.mem.eql(u8, zSlice(l_ptr.*.file[0..]), zSlice(&daemon_file)) or
        !std.mem.eql(u8, zSlice(&s.turn), zSlice(&current_turn))) return null;
    return .{ .stage = s, .lock = &l_ptr.* };
}

fn handleRelease(req: ?*const Value) ?*Value {
    var stage_buf: [4096]u8 = @splat(0);
    if (reqStr(req, "stage", &stage_buf).len > 0) {
        const found = findOwnedStage(req) orelse return errResp("stage has no live lock belonging to this agent and file");
        var resp = makeOkLock(found.lock);
        clearStage(found.stage);
        return resp.intoRaw();
    }
    var agent_buf: [128]u8 = @splat(0);
    _ = reqStr(req, "agent", &agent_buf);
    if (daemon_file[0] == 0) {
        _ = c.lock_release_all_agent(&lt, &agent_buf);
    } else if (c.lock_release_agent(&lt, &agent_buf, &daemon_file) != 0) {
        return errResp("no locks found");
    }
    var resp = okResp();
    return resp.intoRaw();
}

fn handleStatus(req: ?*const Value) ?*Value {
    var req_file_buf: [4096]u8 = @splat(0);
    const requested_file = reqStr(req, "file", &req_file_buf);
    c.lock_expire(&lt);

    var resp = okResp();
    resp.text("file", requested_file);

    const locks_arr = c.dtob_array();
    const now = c.time(null);
    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        const lfile = zSlice(&l.file);
        if (requested_file.len != 0 and !std.mem.eql(u8, lfile, requested_file)) continue;

        const elapsed: c_int = @truncate(now - l.acquired_at);
        const remaining: c_int = @max(0, l.ttl_seconds - elapsed);

        var entry = Message.init();
        putLockFields(&entry, l);
        entry.text("agent", zSlice(&l.agent));
        entry.text("file", lfile);
        entry.int("ttl", remaining);
        c.dtob_array_push(locks_arr, entry.intoRaw());
    }
    if (locks_arr.*.num_elements > 0) {
        resp.val("locks", locks_arr);
    } else {
        c.dtob_free(locks_arr);
    }
    return resp.intoRaw();
}

/// Staging is kept in the daemon: clients cannot change the approved baseline.
const Stage = struct {
    id: c_int = 0,
    existed: bool = false,
    deleting: bool = false,
    destination_id: c_int = 0,
    leaf_link: bool = false,
    make_link: bool = false,
    identity: c.struct_stat = std.mem.zeroes(c.struct_stat),
    destination: [4096]u8 = @splat(0),
    path: [4096]u8 = @splat(0),
    display_agent: [128]u8 = @splat(0),
    turn: [c.TURN_ID_SIZE]u8 = @splat(0),
    base: ?[]u8 = null,
    start: usize = 0,
    length: usize = 0,
    mode: c.mode_t = 0,
};

var stages: [c.MAX_LOCKS]Stage = @splat(Stage{});

fn lockDisplayAgent(agent: [*:0]const u8) [*:0]const u8 {
    const agent_slice = std.mem.span(agent);
    for (&stages) |*s| {
        if (s.id == 0 or s.display_agent[0] == 0) continue;
        const lock = c.lock_find(&lt, s.id);
        if (lock != null and lock.*.active != 0 and std.mem.eql(u8, zSlice(lock.*.agent[0..]), agent_slice))
            return @ptrCast(&s.display_agent);
    }
    return agent;
}

fn clearStage(s: *Stage) void {
    const src = c.lock_find(&lt, s.id);
    const dst = c.lock_find(&lt, s.destination_id);
    if (src != null) c.lock_release_id(&lt, src.*.id);
    if (dst != null) c.lock_release_id(&lt, dst.*.id);
    if (s.path[0] != 0) _ = c.unlink(&s.path);
    if (s.base) |b| rt.allocator.free(b);
    s.* = .{};
}

fn releaseTurnLocks(id: [*c]const u8) callconv(.c) void {
    const turn = rt.cstrSlice(id);
    for (&stages) |*s| {
        if (s.id != 0 and std.mem.eql(u8, zSlice(&s.turn), turn)) clearStage(s);
    }
}

fn reapStages() void {
    for (&stages) |*s| {
        if (s.id != 0 and (c.lock_find(&lt, s.id) == null or
            (s.destination_id != 0 and c.lock_find(&lt, s.destination_id) == null)))
        {
            clearStage(s);
        }
    }
}

fn handleStage(req: ?*const Value) ?*Value {
    var agent_buf: [128]u8 = @splat(0);
    const agent = reqStr(req, "agent", &agent_buf);
    const ls: u32 = @truncate(account.getNumber(req, "line_start"));
    const le: u32 = @truncate(account.getNumber(req, "line_end"));
    if (agent.len == 0 or ls == 0 or le < ls)
        return errResp("invalid stage range or agent");

    var s: Stage = .{};
    rt.copyStrZ(&s.turn, zSlice(&current_turn));
    rt.copyStrZ(&s.display_agent, std.mem.span(eventAgent(req, @ptrCast(&agent_buf))));
    s.deleting = account.getNumber(req, "delete") != 0;
    s.leaf_link = account.getNumber(req, "replace_symlink") != 0;
    s.make_link = account.getNumber(req, "make_symlink") != 0;
    const dest = reqStr(req, "destination", &s.destination);
    const moving = dest.len != 0;

    if ((s.leaf_link and (moving or ls != 1 or le != 2147483647)) or
        (s.make_link and (!s.leaf_link or s.deleting)))
    {
        return errResp("invalid symlink operation");
    }
    if ((s.deleting and moving) or ((s.deleting or moving) and (ls != 1 or le != 2147483647))) {
        return errResp("delete/rename requires an exclusive whole-file stage");
    }
    const file = zSlice(&daemon_file);
    if (s.deleting or moving or s.leaf_link) {
        for (&lt.entries) |*l| {
            if (l.active != 0 and (std.mem.eql(u8, zSlice(&l.file), file) or
                (moving and std.mem.eql(u8, zSlice(&l.file), dest))))
            {
                return errResp("conflict: source or destination is locked");
            }
        }
        var dst: c.struct_stat = undefined;
        if (moving and (std.mem.eql(u8, file, dest) or c.lstat(&s.destination, &dst) == 0 or rt.errnoVal() != c.ENOENT)) {
            return errResp("rename destination must not exist");
        }
    }

    var st: c.struct_stat = undefined;
    s.existed = c.lstat(&daemon_file, &st) == 0;
    if (s.existed) s.identity = st;
    if (s.leaf_link and (!s.existed or !io.isLnk(st.st_mode)))
        return errResp("expected existing symlink");
    if (!s.existed and (s.deleting or moving))
        return errResp("source must exist");
    if (s.leaf_link) {
        var link_buf: [4096]u8 = undefined;
        if (io.readSymlinkTarget(@ptrCast(&daemon_file), &link_buf)) |target| {
            s.base = rt.allocator.dupe(u8, target) catch null;
        }
        s.mode = 0o644;
    } else if (s.existed) {
        s.base = io.readRegularSlice(@ptrCast(&daemon_file), SSIZE_MAX_USIZE, &s.mode);
    } else if (rt.errnoVal() == c.ENOENT and ls == 1) {
        s.base = rt.allocator.alloc(u8, 0) catch null;
        s.mode = 0o644;
    }
    const base = s.base orelse
        return errResp("cannot read staging baseline: expected readable regular file or new file at line 1");
    var base_owned = true;
    defer if (base_owned) rt.allocator.free(base);

    const range = io.Snap.view(base).computeRange("", ls, le) catch
        return errResp("stage range starts beyond EOF");
    s.start = @intCast(range.start);
    s.length = @intCast(range.length);

    if (c.turn_prepare(&current_turn, &daemon_file) != 0 or
        (moving and c.turn_prepare(&current_turn, &s.destination) != 0))
    {
        return errResp("cannot flush history or join turn before granting lock");
    }
    s.id = c.lock_acquire(&lt, &agent_buf, &daemon_file, @intCast(s.start), s.length, ls, le);
    if (s.id < 0) {
        return conflictResponse(
            c.lock_blocker(&lt, &agent_buf, &daemon_file, @intCast(s.start), s.length),
            eventAgent(req, @ptrCast(&agent_buf)),
            @ptrCast(&daemon_file),
            ls,
            le,
        );
    }
    base_owned = false;
    if (moving) {
        s.destination_id = c.lock_acquire(&lt, &agent_buf, &s.destination, 0, 0, 1, 2147483647);
        if (s.destination_id < 0) {
            clearStage(&s);
            return errResp("cannot reserve rename destination");
        }
    }
    const stage_z = rt.bufPrintZ(&s.path, "{s}/stage-XXXXXX", .{config.alock_sock_dir}) catch {
        s.path[0] = 0;
        clearStage(&s);
        return errResp("cannot create staging file");
    };
    var written: usize = 0;
    var cloned: c_int = 0;
    if (!io.buildReplacementTemp(
        stage_z,
        if (s.existed and !s.leaf_link) @ptrCast(&daemon_file) else null,
        base,
        0,
        0,
        "",
        0o600,
        &written,
        &cloned,
    )) {
        clearStage(&s);
        return errResp("cannot create staging file");
    }
    for (&stages) |*slot| {
        if (slot.id == 0) {
            slot.* = s;
            break;
        }
    }
    c.turn_join(&current_turn, &daemon_file);
    if (moving) c.turn_join(&current_turn, &s.destination);
    const lock = c.lock_find(&lt, s.id);
    rt.copyStrZ(lock.*.display_agent[0..], zSlice(&s.display_agent));
    awatchLockNotify(eventAgent(req, @ptrCast(&agent_buf)), @ptrCast(&daemon_file), ls, le, "granted", null);
    var resp = makeOkLock(&lock.*);
    resp.text("stage", zSlice(&s.path));
    resp.number("operation", if (s.deleting) 1 else if (moving) 2 else 0);
    return resp.intoRaw();
}

fn handleCommit(req: ?*const Value) ?*Value {
    var author_buf: [128]u8 = @splat(0);
    if (checkAuthorAndHistory(req, &author_buf)) |e| return e;

    const found = findOwnedStage(req) orelse return errResp("stage has no live lock belonging to this agent and file");
    const s = found.stage;
    const l = found.lock;
    var edited_opt: ?[]u8 = null;
    var current_opt: ?[]u8 = null;
    var mode: c.mode_t = 0;

    defer {
        if (edited_opt) |e| rt.allocator.free(e);
        if (current_opt) |cur| rt.allocator.free(cur);
        clearStage(s);
    }

    if (s.deleting) {
        var st: c.struct_stat = undefined;
        if (c.lstat(&s.path, &st) == 0 or rt.errnoVal() != c.ENOENT)
            return errResp("delete proposal must remove the staging file");
        edited_opt = rt.allocator.alloc(u8, 0) catch null;
    } else {
        edited_opt = io.readRegularSlice(@ptrCast(&s.path), SSIZE_MAX_USIZE, &mode);
    }
    const edited = edited_opt orelse
        return errResp("cannot read staged proposal: expected readable regular file snapshot");

    const base = s.base.?;
    const suffix = base.len - s.start - s.length;
    if (edited.len < s.start + suffix or
        !std.mem.eql(u8, edited[0..s.start], base[0..s.start]) or
        !std.mem.eql(u8, edited[edited.len - suffix ..], base[base.len - suffix ..]))
    {
        return errResp("rejected: staged changes extend outside the acquired range");
    }

    if (s.leaf_link) {
        var st: c.struct_stat = undefined;
        var link_buf: [4096]u8 = undefined;
        if (c.lstat(&daemon_file, &st) == 0 and io.isLnk(st.st_mode) and
            st.st_dev == s.identity.st_dev and st.st_ino == s.identity.st_ino)
        {
            if (io.readSymlinkTarget(@ptrCast(&daemon_file), &link_buf)) |t| {
                current_opt = rt.allocator.dupe(u8, t) catch null;
            }
        }
    } else if (s.deleting) {
        var st: c.struct_stat = undefined;
        if (c.lstat(&daemon_file, &st) == 0 and io.isReg(st.st_mode) and
            st.st_dev == s.identity.st_dev and st.st_ino == s.identity.st_ino)
        {
            current_opt = io.readRegularSlice(@ptrCast(&daemon_file), SSIZE_MAX_USIZE, &mode);
        }
    } else if (s.existed) {
        current_opt = io.readRegularSlice(@ptrCast(&daemon_file), SSIZE_MAX_USIZE, &mode);
    } else {
        var st: c.struct_stat = undefined;
        if (c.lstat(&daemon_file, &st) < 0 and rt.errnoVal() == c.ENOENT)
            current_opt = rt.allocator.alloc(u8, 0) catch null;
    }

    const current = current_opt orelse return errResp("rejected: locked content changed since staging");
    if (l.byte_start < 0) return errResp("rejected: locked content changed since staging");
    const start: usize = @intCast(l.byte_start);
    if (start > current.len or s.length > current.len - start or l.length != s.length or
        !std.mem.eql(u8, current[start .. start + s.length], base[s.start .. s.start + s.length]))
    {
        return errResp("rejected: locked content changed since staging");
    }

    var agent_buf: [128]u8 = @splat(0);
    _ = reqStr(req, "agent", &agent_buf);
    const disp = eventAgent(req, @ptrCast(&agent_buf));
    const author_z: [*:0]const u8 = @ptrCast(&author_buf);
    const file_z: [*:0]const u8 = @ptrCast(&daemon_file);

    if (s.make_link) {
        io.replaceSymlink(zSlice(&daemon_file), file_z, edited) catch |e| return switch (e) {
            error.InvalidTarget => errResp("symlink proposal must contain only a nonempty link target, without newline or NUL"),
            error.PathTooLong => errResp("symlink path too long"),
            error.CreateFailed => errResp("cannot create symlink proposal"),
            error.ReplaceFailed => errResp("cannot replace symlink"),
        };
        awatchNotify(disp, author_z, file_z, 1, l.line_end, current, edited);
        var resp = makeOkEdit(l, 1, 0);
        recordHistoryInto(&resp, file_z, author_z, "symlink", current, edited);
        _ = c.lock_release_agent(&lt, &agent_buf, &daemon_file);
        return resp.intoRaw();
    }

    const dest = zSlice(&s.destination);
    if (s.deleting or dest.len != 0) {
        if (start != 0 or current.len != base.len or l.length != current.len)
            return errResp("rejected: whole-file baseline changed");
        var resp: Message = undefined;
        if (s.deleting) {
            if (c.unlink(&daemon_file) != 0) return errResp("cannot delete source");
            awatchNotify(disp, author_z, file_z, 1, l.line_end, current, "");
            resp = makeOkLock(l);
        } else {
            // Publish without overwriting even an uncooperative concurrent creator.
            var temp: [4096]u8 = undefined;
            const temp_z = rt.bufPrintZ(&temp, "{s}.alock-XXXXXX", .{dest}) catch
                return errResp("destination path too long");
            var written: usize = 0;
            var cloned: c_int = 0;
            var failed = !io.buildReplacementTemp(temp_z, @ptrCast(&s.path), edited, 0, 0, "", s.mode, &written, &cloned);
            if (!failed) failed = c.link(temp_z.ptr, &s.destination) != 0;
            if (!failed and c.unlink(&daemon_file) != 0) {
                _ = c.unlink(&s.destination);
                failed = true;
            }
            _ = c.unlink(temp_z.ptr);
            if (failed) return errResp("cannot rename source (destination must not exist)");
            awatchNotify(disp, author_z, file_z, 1, l.line_end, current, "");
            awatchNotify(disp, author_z, @ptrCast(&s.destination), 1, l.line_end, "", edited);
            resp = makeOkEdit(l, 1, 0);
            resp.text("destination", dest);
        }
        // Invalidate same-agent locks acquired after staging as well.
        recordHistoryInto(&resp, file_z, author_z, if (s.deleting) "delete" else "rename-source", current, "");
        if (dest.len != 0) recordHistoryInto(&resp, @ptrCast(&s.destination), author_z, "rename-destination", "", edited);
        _ = c.lock_release_agent(&lt, &agent_buf, &daemon_file);
        if (dest.len != 0) _ = c.lock_release_agent(&lt, &agent_buf, &s.destination);
        return resp.intoRaw();
    }

    const rep_len = edited.len - s.start - suffix;
    return applyEdit(l, current, start, s.length, edited[s.start .. s.start + rep_len], s.mode, l.line_start, l.line_end, !s.existed, author_z, disp);
}

fn handleMkdir(req: ?*const Value) ?*Value {
    var author_buf: [128]u8 = @splat(0);
    _ = reqStr(req, "author", &author_buf);
    if (c.history_author_valid(&author_buf) == 0) return errResp("--author is required");
    if (c.turn_prepare(&current_turn, &daemon_file) != 0)
        return errResp("cannot flush history before directory creation");
    if (c.mkdir(&daemon_file, 0o755) != 0)
        return errResp("cannot create directory (destination must be absent)");
    c.turn_join(&current_turn, &daemon_file);
    var resp = okResp();
    recordHistoryInto(&resp, @ptrCast(&daemon_file), @ptrCast(&author_buf), "mkdir", "", "directory\n");
    return resp.intoRaw();
}

fn handleClient(client_fd: c_int) void {
    var timeout: c.struct_timeval = .{ .tv_sec = 1, .tv_usec = 0 };
    _ = c.setsockopt(client_fd, c.SOL_SOCKET, c.SO_RCVTIMEO, &timeout, @sizeOf(c.struct_timeval));
    _ = c.setsockopt(client_fd, c.SOL_SOCKET, c.SO_SNDTIMEO, &timeout, @sizeOf(c.struct_timeval));
    var req_len: usize = 0;
    const req_data = c.ipc_recv(client_fd, &req_len);
    if (req_data == null) return;
    if (req_len != 0 and req_data[0] == '{') {
        c.activity_client(client_fd, req_data, req_len);
        c.free(req_data);
        return;
    }

    const req = c.dtob_decode(req_data, req_len);
    c.free(req_data);
    if (req == null) return;

    var cmd_buf: [64]u8 = @splat(0);
    const cmd = reqStr(req, "cmd", &cmd_buf);
    _ = reqStr(req, "file", &daemon_file);
    _ = reqStr(req, "turn", &current_turn);

    c.account_expire(&lt);
    c.turn_expire(releaseTurnLocks);
    c.lock_expire(&lt);
    reapStages();

    const resp: ?*Value = if (std.mem.eql(u8, cmd, "capabilities")) blk: {
        var m = okResp();
        m.number("author_required", 1);
        m.number("file_operations", 1);
        m.number("turns", 1);
        m.number("account_flow", 1);
        m.number("activity", 1);
        m.number("pid", @intCast(c.getpid()));
        m.number("nab", 1);
        m.number("nab_format", config.nab_format);
        break :blk m.intoRaw();
    } else if (std.mem.eql(u8, cmd, "turn-heartbeat") or std.mem.eql(u8, cmd, "turn-end")) blk: {
        const failed = if (std.mem.eql(u8, cmd, "turn-end")) end: {
            releaseTurnLocks(&current_turn);
            break :end c.turn_end(&current_turn);
        } else c.turn_heartbeat(&current_turn);
        if (failed != 0) break :blk errResp("turn lifecycle failed; pending history retained");
        var m = okResp();
        break :blk m.intoRaw();
    } else if (std.mem.eql(u8, cmd, "account"))
        c.account_request(req, &lt)
    else if (std.mem.eql(u8, cmd, "release"))
        handleRelease(req)
    else if (std.mem.eql(u8, cmd, "status"))
        handleStatus(req)
    else if (std.mem.eql(u8, cmd, "stage"))
        handleStage(req)
    else if (std.mem.eql(u8, cmd, "mkdir"))
        handleMkdir(req)
    else if (std.mem.eql(u8, cmd, "commit"))
        handleCommit(req)
    else
        errResp("unknown command");

    c.dtob_free(req);
    reapStages();

    if (resp) |r| {
        var resp_len: usize = 0;
        const resp_data = c.dtob_encode_wire(r, &resp_len);
        c.dtob_free(r);
        if (resp_data != null) {
            _ = c.ipc_send(client_fd, resp_data, resp_len);
            c.free(resp_data);
        }
    }
}

fn daemonRun(listen_fd: c_int) void {
    c.history_recover();
    // slot 0 is the daemon's own socket; the rest are the NFS views' listeners
    // and connections (nfs.zig), polled in the same loop
    var fds: [1 + nfs.MAX_POLL]c.struct_pollfd = undefined;

    var last_activity = c.time(null);
    while (true) {
        const viewers = c.activity_poll();
        fds[0] = .{ .fd = listen_fd, .events = c.POLLIN, .revents = 0 };
        const nfs_n = nfs.collect(fds[1..]);
        var timeout: c_int = if (viewers != 0) 50 else 1000;
        const nfs_wait = nfs.pollTimeoutMs();
        if (nfs_wait >= 0 and nfs_wait < timeout) timeout = nfs_wait;
        const ret = c.poll(&fds, @intCast(1 + nfs_n), timeout);
        c.account_expire(&lt);
        c.turn_expire(releaseTurnLocks);
        c.lock_expire(&lt); // range locks idle past their lease go here, busy loop or not
        nfs.tick();
        if (ret > 0) nfs.service(fds[1..], nfs_n);

        if (ret == 0) {
            reapStages();
            if (viewers == 0 and lt.count == 0 and c.turns_active() == 0 and
                c.account_active() == 0 and !nfs.active() and
                c.time(null) - last_activity >= @divTrunc(EXPIRE_INTERVAL_MS, 1000))
            {
                break;
            }
            continue;
        }

        if (ret > 0 and (fds[0].revents & c.POLLIN) != 0) {
            const client = c.accept(listen_fd, null, null);
            if (client >= 0) {
                last_activity = c.time(null);
                handleClient(client);
                _ = c.close(client);
                c.lock_expire(&lt);
            }
        }
    }

    _ = c.close(listen_fd);
    c.ipc_cleanup(&daemon_sock);
}

fn daemonCapable(sock_path: [*c]const u8, needs_turns: bool) c_int {
    const fd = c.ipc_connect(sock_path);
    if (fd < 0) return -1;
    defer _ = c.close(fd);
    var timeout: c.struct_timeval = .{ .tv_sec = 3, .tv_usec = 0 };
    _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_RCVTIMEO, &timeout, @sizeOf(c.struct_timeval));
    _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_SNDTIMEO, &timeout, @sizeOf(c.struct_timeval));
    var req = Message.init();
    defer req.deinit();
    req.text("cmd", "capabilities");
    const reply = io.ipcRpc(fd, req.ptr) orelse return -1;
    defer c.dtob_free(reply);
    return if (account.getNumber(reply, "author_required") == 1 and
        account.getNumber(reply, "nab") == 1 and
        account.getNumber(reply, "nab_format") == config.nab_format and
        account.getNumber(reply, "file_operations") == 1 and
        (!needs_turns or account.getNumber(reply, "turns") == 1))
        1
    else
        0;
}

export fn daemon_author_capable(sock_path: [*c]const u8) c_int {
    return daemonCapable(sock_path, false);
}

export fn daemon_turn_capable(sock_path: [*c]const u8) c_int {
    return daemonCapable(sock_path, true);
}

const SignalHandler = ?*const align(1) fn (c_int) callconv(.c) void;
extern "c" fn signal(sig: c_int, handler: SignalHandler) callconv(.c) SignalHandler;
const sig_dfl: SignalHandler = null;
const sig_ign: SignalHandler = @ptrFromInt(1);

export fn daemon_spawn(file: [*c]const u8, sock_path: [*c]u8, pathsz: usize) c_int {
    c.ipc_socket_path(file, sock_path, pathsz);
    _ = c.mkdir(config.alock_sock_dir.ptr, 0o700);
    const guard = c.open(startup_lock_path.ptr, c.O_CREAT | c.O_RDWR, @as(c_uint, 0o600));
    if (guard < 0) return -1;
    defer _ = c.close(guard);
    if (c.flock(guard, c.LOCK_EX) != 0) return -1;

    const test_fd = c.ipc_connect(sock_path);
    if (test_fd >= 0) {
        _ = c.close(test_fd);
        return 0;
    }

    var ready_pipe: [2]c_int = undefined;
    if (c.pipe(&ready_pipe) < 0) return -1;

    const pid = c.fork();
    if (pid < 0) {
        _ = c.close(ready_pipe[0]);
        _ = c.close(ready_pipe[1]);
        return -1;
    }

    if (pid == 0) {
        _ = c.close(guard);
        _ = c.close(ready_pipe[0]);
        // The bridge may start us while serving a client. Do not retain its
        // listener/client sockets (or any other caller-owned descriptors).
        var maxfd = c.sysconf(c._SC_OPEN_MAX);
        if (maxfd < 0) maxfd = 65536;
        var fd: c_int = 3;
        while (fd < maxfd) : (fd += 1) {
            if (fd != ready_pipe[1]) _ = c.close(fd);
        }
        _ = signal(c.SIGINT, sig_dfl);
        _ = signal(c.SIGTERM, sig_dfl);
        _ = c.setsid();

        rt.copyStrZ(&daemon_file, rt.cstrSlice(file));
        rt.copyStrZ(&daemon_sock, rt.cstrSlice(sock_path));

        c.locktable_init(&lt);
        lt.on_release = lockReleased;
        nfs.init(&lt);

        const listen_fd = c.ipc_listen(sock_path);
        if (listen_fd < 0) {
            _ = c.write(ready_pipe[1], "E", 1);
            _ = c.close(ready_pipe[1]);
            c._exit(1);
        }

        _ = c.write(ready_pipe[1], "R", 1);
        _ = c.close(ready_pipe[1]);

        // Keep standard descriptors reserved: long-lived activity viewers
        // change descriptor reuse, and embedded nab diagnostics must never
        // write into a file that happened to be opened as fd 1 or 2.
        const null_fd = c.open("/dev/null", c.O_RDWR);
        if (null_fd < 0) c._exit(1);
        var std_fd: c_int = c.STDIN_FILENO;
        while (std_fd <= c.STDERR_FILENO) : (std_fd += 1) {
            if (c.dup2(null_fd, std_fd) < 0) c._exit(1);
        }
        if (null_fd > c.STDERR_FILENO) _ = c.close(null_fd);
        _ = signal(c.SIGPIPE, sig_ign);

        daemonRun(listen_fd);
        c._exit(0);
    }

    _ = c.close(ready_pipe[1]);
    var buf: u8 = 0;
    const n = c.read(ready_pipe[0], &buf, 1);
    _ = c.close(ready_pipe[0]);
    return if (n == 1 and buf == 'R') 0 else -1;
}
