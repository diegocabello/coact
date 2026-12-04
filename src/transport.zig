//! Separate-account CLI and local Unix/remote-client bridge (`serve`).
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const account = @import("account.zig");
const activity = @import("activity.zig");
const io = @import("account_io.zig");
const config = @import("config.zig");
const nfs = @import("nfs.zig");
const builtin = @import("builtin");

const Value = account.Value;
const Message = account.Message;
const Err = account.Err;
const Fail = account.Fail;

extern "c" fn account_daemon(value: ?*Value) ?*Value;
extern "c" fn account_target_mode(root: [*:0]const u8, relative: [*:0]const u8, out: [*]u8, allow_link: c_int) c_int;
extern "c" fn account_peer(fd: c_int, uid: c_uint) c_int;
extern "c" fn account_user(name: [*:0]const u8) c_int;
extern "c" fn account_root(path: [*:0]const u8, out: [*]u8) c_int;
extern "c" fn account_temp(data: ?[*]const u8, size: usize, out: [*]u8) c_int;
extern "c" fn account_load(path: [*:0]const u8, size: *usize) ?[*]u8;
extern "c" fn account_signals() void;
extern "c" fn account_stopped() c_int;
extern "c" fn account_control() c_int;
extern "c" fn account_envelope_valid(value: ?*const Value) c_int;

pub fn setSocketTimeouts(fd: c_int, secs: c_long) void {
    const tv: c.timeval = .{ .tv_sec = secs, .tv_usec = 0 };
    _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_RCVTIMEO, &tv, @sizeOf(c.timeval));
    _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_SNDTIMEO, &tv, @sizeOf(c.timeval));
}

fn setFdNonBlocking(fd: c_int, nonblocking: bool) void {
    const flags = c.fcntl(fd, c.F_GETFL, @as(c_int, 0));
    if (flags < 0) return;
    _ = c.fcntl(fd, c.F_SETFL, if (nonblocking) (flags | c.O_NONBLOCK) else (flags & ~@as(c_int, c.O_NONBLOCK)));
}

pub fn sleepMs(ms: u64) void {
    const ts: c.timespec = .{ .tv_sec = @intCast(ms / 1000), .tv_nsec = @intCast((ms % 1000) * 1_000_000) };
    _ = c.nanosleep(&ts, null);
}

pub fn stdoutLine(line: []const u8) void {
    _ = io.writeAllFd(c.STDOUT_FILENO, line);
    _ = io.writeAllFd(c.STDOUT_FILENO, "\n");
}

pub fn stdoutJson(val: anytype, err: *Err) Fail!void {
    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer out.deinit();
    std.json.Stringify.value(val, .{}, &out.writer) catch return err.oom();
    stdoutLine(out.written());
}

pub fn stderrLine(msg: []const u8) void {
    _ = io.writeAllFd(c.STDERR_FILENO, "coact: ");
    _ = io.writeAllFd(c.STDERR_FILENO, msg);
    _ = io.writeAllFd(c.STDERR_FILENO, "\n");
}

pub const EncodedBuf = struct {
    ptr: ?[*]u8,
    len: usize,
    pub fn slice(self: EncodedBuf) []const u8 {
        return if (self.len == 0) "" else self.ptr.?[0..self.len];
    }
    pub fn deinit(self: EncodedBuf) void {
        if (self.ptr) |p| c.free(p);
    }
};

pub fn encode(m: *const Message, err: *Err) Fail!EncodedBuf {
    var size: usize = 0;
    const ptr = c.dtob_encode_wire(m.ptr, &size) orelse return err.set(500, "Cannot encode DTOB");
    return .{ .ptr = ptr, .len = size };
}

pub fn decode(data: []const u8, err: *Err) Fail!Message {
    if (data.len > 0 and data[0] == '{' and data.len <= 16384) {
        var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, data, .{}) catch
            return err.set(400, "Invalid activity envelope");
        defer parsed.deinit();
        if (parsed.value != .object) return err.set(400, "Unsupported JSON command");
        const cmd = parsed.value.object.get("cmd") orelse return err.set(400, "Unsupported JSON command");
        if (cmd != .string or !std.mem.eql(u8, cmd.string, "activity"))
            return err.set(400, "Unsupported JSON command");

        var ev_out: std.Io.Writer.Allocating = .init(rt.allocator);
        defer ev_out.deinit();
        if (parsed.value.object.get("event")) |ev| {
            std.json.Stringify.value(ev, .{}, &ev_out.writer) catch return err.oom();
        } else {
            ev_out.writer.writeAll("null") catch return err.oom();
        }
        var message = Message.init();
        message.text("operation", "activity");
        message.text("event", ev_out.written());
        return message;
    }
    if (data.len > account.frameLimit()) return err.set(413, "DTOB envelope exceeds limit");
    const raw_ptr: ?[*]const u8 = if (data.len == 0) @ptrCast("") else data.ptr;
    const ptr = c.dtob_decode(raw_ptr, data.len);
    if (account_envelope_valid(ptr) == 0) {
        if (ptr != null) c.dtob_free(ptr);
        return err.set(400, "Malformed or duplicate-key DTOB envelope");
    }
    return .{ .ptr = ptr };
}

fn loadFile(path: []const u8, err: *Err) Fail![]u8 {
    const path_z = try account.dupZ(path, err);
    defer rt.allocator.free(path_z);
    var size: usize = 0;
    const ptr = account_load(path_z.ptr, &size) orelse return err.set(400, "Cannot read bounded regular input");
    defer c.free(ptr);
    return rt.allocator.dupe(u8, if (size == 0) "" else ptr[0..size]) catch return err.oom();
}

fn writeTemporary(data: []const u8, err: *Err) Fail![]u8 {
    var path: [4096]u8 = @splat(0);
    const ptr: ?[*]const u8 = if (data.len == 0) @ptrCast("") else data.ptr;
    if (account_temp(ptr, data.len, &path) != 0) return err.set(500, "Cannot write temporary proposal");
    return rt.allocator.dupe(u8, std.mem.sliceTo(&path, 0)) catch return err.oom();
}

fn saveFile(path: []const u8, data: []const u8, exists: bool, err: *Err) Fail!void {
    const path_z = try account.dupZ(path, err);
    defer rt.allocator.free(path_z);
    const ptr: ?*const anyopaque = if (data.len == 0) @ptrCast("") else @ptrCast(data.ptr);
    if (c.account_publish(path_z.ptr, ptr, data.len, 0o600, @intFromBool(exists)) != 0)
        return err.set(500, "Cannot write proposal metadata");
}

fn sendFrame(fd: c_int, m: *const Message, err: *Err) Fail!void {
    const encoded = try encode(m, err);
    defer encoded.deinit();
    if (encoded.len > account.frameLimit()) return err.set(413, "DTOB frame exceeds limit");
    var header: [4]u8 = undefined;
    std.mem.writeInt(u32, &header, @intCast(encoded.len), .little);
    if (!io.writeAllFd(fd, &header) or !io.writeAllFd(fd, encoded.slice()))
        return err.set(502, "Transport write failed");
}

fn recvFrame(fd: c_int, err: *Err) Fail!Message {
    var header: [4]u8 = undefined;
    if (!io.readExactFd(fd, &header)) return err.set(502, "Transport read failed");
    const size: usize = std.mem.readInt(u32, &header, .little);
    if (size > account.frameLimit()) return err.set(413, "DTOB frame exceeds limit");
    const data = rt.allocator.alloc(u8, size) catch return err.oom();
    defer rt.allocator.free(data);
    if (size > 0 and !io.readExactFd(fd, data)) return err.set(502, "Transport read failed");
    return decode(data, err);
}

fn connectUnix(path: []const u8, err: *Err) Fail!c_int {
    const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM, 0);
    if (fd < 0) return err.set(502, "Cannot create Unix socket");
    errdefer _ = c.close(fd);
    var addr: c.sockaddr_un = std.mem.zeroes(c.sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    if (path.len >= addr.sun_path.len) return err.set(400, "Socket path too long");
    @memcpy(addr.sun_path[0..path.len], path);
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr_un)) != 0)
        return err.set(502, "Cannot connect to account bridge socket");
    return fd;
}

fn exchange(socket_path: []const u8, message: *const Message, err: *Err) Fail!Message {
    const fd = try connectUnix(socket_path, err);
    defer _ = c.close(fd);
    setSocketTimeouts(fd, 25);
    try sendFrame(fd, message, err);
    return recvFrame(fd, err);
}

pub fn callDaemon(req: *Message, err: *Err) Fail!Message {
    req.text("cmd", "account");
    const ptr = account_daemon(req.ptr) orelse return err.set(502, "Daemon unavailable; verify outcome before retrying");
    return .{ .ptr = ptr };
}

fn checked(m_in: Message, err: *Err) Fail!Message {
    var m = m_in;
    if (account.getNumber(m.ptr, "ok") == 1) return m;
    defer m.deinit();
    const status = account.getNumber(m.ptr, "status");
    var tmp_err: Err = .{};
    defer tmp_err.deinit();
    const text = account.getText(m.ptr, "error", 4096, &tmp_err) catch "";
    const copy = rt.allocator.dupe(u8, text) catch return err.set(status, "");
    return err.setOwned(status, copy);
}

pub fn warmupDaemon(err: *Err) Fail!void {
    var warmup = Message.init();
    defer warmup.deinit();
    warmup.text("operation", "heartbeat");
    const tok = try account.tokenAlloc(err);
    defer rt.allocator.free(tok);
    warmup.text("session", tok);
    var resp = try checked(try callDaemon(&warmup, err), err);
    resp.deinit();
}

fn isValidOperation(op: []const u8) bool {
    const ops = [_][]const u8{ "lock", "diff", "commit", "conclude", "heartbeat", "release", "activity", "mkdir", "range-lock", "range-renew", "range-release", "nfs-open", "nfs-close" };
    for (ops) |valid| if (std.mem.eql(u8, op, valid)) return true;
    return false;
}

pub fn applyScope(req: *Message, root_dir: []const u8, session: []const u8, is_remote: bool, err: *Err) Fail!void {
    req.text("session", session);
    req.number("remote", @intFromBool(is_remote));
    const operation = try account.getText(req.ptr, "operation", 32, err);
    if (!isValidOperation(operation)) return err.set(400, "Unknown account operation");
    if (std.mem.eql(u8, operation, "activity")) req.text("activity_root", root_dir);
    if (std.mem.startsWith(u8, operation, "nfs-")) {
        // the view is local to the machine the agent runs on
        if (is_remote) return err.set(403, "NFS views are not served remotely");
        req.text("nfs_root", root_dir);
    }
    // renew and release name a file only when they are limited to one
    const range_optional = std.mem.eql(u8, operation, "range-renew") or std.mem.eql(u8, operation, "range-release");
    const names_file = (try account.getText(req.ptr, "file", 4095, err)).len > 0;
    if (std.mem.eql(u8, operation, "lock") or std.mem.eql(u8, operation, "mkdir") or
        std.mem.eql(u8, operation, "range-lock") or (range_optional and names_file))
    {
        const rel_z = try account.dupZ(try account.getText(req.ptr, "file", 4095, err), err);
        defer rt.allocator.free(rel_z);
        const root_z = try account.dupZ(root_dir, err);
        defer rt.allocator.free(root_z);
        const allow_link: c_int = if (std.mem.eql(u8, operation, "lock") and
            (account.getNumber(req.ptr, "delete") != 0 or account.getNumber(req.ptr, "replace_symlink") != 0)) 1 else 0;
        var path: [4096]u8 = @splat(0);
        if (account_target_mode(root_z.ptr, rel_z.ptr, &path, allow_link) == 0)
            return err.set(403, "Unsafe path or target permissions");
        req.text("file", std.mem.sliceTo(&path, 0));
    }
}

fn forwardRemote(req: *const Message, url: []const u8, authorization: []const u8, client: *std.http.Client, err: *Err) Fail!Message {
    const operation = try account.getText(req.ptr, "operation", 32, err);
    if (!isValidOperation(operation)) return err.set(400, "Unknown remote operation");

    const encoded = try encode(req, err);
    defer encoded.deinit();

    const target_url = std.fmt.allocPrint(rt.allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, url, "/"), operation }) catch return err.oom();
    defer rt.allocator.free(target_url);

    const fail_msg = "Remote transport failed; outcome may be unknown";
    const uri = std.Uri.parse(target_url) catch return err.set(502, fail_msg);
    var file_err: Err = .{};
    defer file_err.deinit();
    const req_file = account.getText(req.ptr, "file", 4095, &file_err) catch "";
    var extra_hdr_buf: [1]std.http.Header = undefined;
    const extra_hdrs: []const std.http.Header = if (req_file.len > 0) blk: {
        extra_hdr_buf[0] = .{ .name = "x-coact-file", .value = req_file };
        break :blk extra_hdr_buf[0..1];
    } else &.{};
    var http_req = client.request(.POST, uri, .{
        .redirect_behavior = .unhandled,
        .keep_alive = false,
        .headers = .{
            .content_type = .{ .override = "application/vnd.dtob" },
            .authorization = .{ .override = authorization },
            .accept_encoding = .omit,
        },
        .extra_headers = extra_hdrs,
    }) catch return err.set(502, fail_msg);
    defer http_req.deinit();

    if (http_req.connection) |conn| setSocketTimeouts(conn.stream_reader.stream.socket.handle, 20);
    http_req.transfer_encoding = .{ .content_length = encoded.len };
    var body_writer = http_req.sendBodyUnflushed(&.{}) catch return err.set(502, fail_msg);
    body_writer.writer.writeAll(encoded.slice()) catch return err.set(502, fail_msg);
    body_writer.end() catch return err.set(502, fail_msg);
    if (http_req.connection) |conn| conn.flush() catch return err.set(502, fail_msg);

    var response = http_req.receiveHead(&.{}) catch return err.set(502, fail_msg);
    const status_code: u64 = @intFromEnum(response.head.status);
    const is_dtob = if (response.head.content_type) |ct| std.mem.startsWith(u8, ct, "application/vnd.dtob") else false;
    if (!is_dtob) {
        if (status_code == 402) {
            return account.errorMessage(402, "Payment required (402): free tier exceeded and USDC credit balance is insufficient; run `coact billing` to top up");
        }
        return account.errorMessage(status_code, "Remote endpoint did not return DTOB");
    }

    var transfer_buf: [8192]u8 = undefined;
    const reader = response.reader(&transfer_buf);
    const max_read = account.frameLimit() + 1;
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(rt.allocator);
    var chunk_buf: [16384]u8 = undefined;
    while (data.items.len < max_read) {
        const want = @min(chunk_buf.len, max_read - data.items.len);
        const n = reader.readSliceShort(chunk_buf[0..want]) catch return err.set(502, fail_msg);
        if (n == 0) break;
        data.appendSlice(rt.allocator, chunk_buf[0..n]) catch return err.oom();
    }
    return decode(data.items, err);
}

fn closeViewOverSocket(socket_path: []const u8) void {
    var req = Message.init();
    defer req.deinit();
    req.text("operation", "nfs-close");
    var e: Err = .{};
    if (exchange(socket_path, &req, &e)) |r| {
        var rr = r;
        rr.deinit();
    } else |_| e.deinit();
}

/// Open the agent's view of the bridge's root and mount it at `dir_z` with the
/// system mount_nfs (macOS, no root). Returns the loopback port it listens on.
pub fn mountView(socket_path: []const u8, dir_z: [:0]const u8, err: *Err) Fail!u64 {
    if (builtin.os.tag != .macos) return err.set(400, "Views are only supported on macOS");
    var req = Message.init();
    defer req.deinit();
    req.text("operation", "nfs-open");
    var response = try checked(try exchange(socket_path, &req, err), err);
    defer response.deinit();
    const port = account.getNumber(response.ptr, "port");
    var opts_buf: [160]u8 = undefined;
    const opts = rt.bufPrintZ(&opts_buf, "vers=3,tcp,port={d},mountport={d},locallocks,noresvport,actimeo=0,sync", .{ port, port }) catch
        return err.oom();
    const argv = [_]?[*:0]const u8{ "/sbin/mount_nfs", "-o", opts.ptr, "localhost:/", dir_z.ptr, null };
    if (runWait(&argv, false) != 0) {
        // a view nobody mounted is just a listening port: take it back
        closeViewOverSocket(socket_path);
        return err.set(500, "mount_nfs failed");
    }
    return port;
}

/// Unmount a view and close its server. With `force`, a busy mount (an agent
/// process still has its working directory inside) is forced.
pub fn unmountView(socket_path: []const u8, dir_z: [:0]const u8, force: bool, err: *Err) Fail!void {
    const plain = [_]?[*:0]const u8{ "/sbin/umount", dir_z.ptr, null };
    var rc = runWait(&plain, true);
    if (rc != 0 and force) {
        const hard = [_]?[*:0]const u8{ "/sbin/umount", "-f", dir_z.ptr, null };
        rc = runWait(&hard, true);
    }
    closeViewOverSocket(socket_path);
    if (rc != 0) return err.set(500, "umount failed");
}

/// Run a program (argv ends in null) and wait; its exit status, or -1.
fn runWait(argv: []const ?[*:0]const u8, quiet: bool) c_int {
    const pid = c.fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (quiet) {
            const null_fd = c.open("/dev/null", c.O_RDWR);
            if (null_fd >= 0) {
                _ = c.dup2(null_fd, c.STDOUT_FILENO);
                _ = c.dup2(null_fd, c.STDERR_FILENO);
            }
        }
        _ = c.execv(argv[0].?, @ptrCast(@constCast(argv.ptr)));
        c._exit(127);
    }
    var status: c_int = 0;
    if (c.waitpid(pid, &status, 0) < 0) return -1;
    return if ((status & 0x7f) == 0) (status >> 8) & 0xff else -1;
}

fn envSocket() ?[]const u8 {
    const value = c.getenv("ALOCK_SOCKET");
    if (value == null) return null;
    const s = std.mem.span(value);
    return if (s.len > 0) s else null;
}

fn findOptional(args: []const []const u8, key: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i + 1 < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], key)) return args[i + 1];
    }
    return null;
}

pub fn findOption(args: []const []const u8, key: []const u8, err: *Err) Fail![]const u8 {
    return findOptional(args, key) orelse err.fmt(400, "Missing {s}", .{key}, "Missing required option");
}

pub fn hasFlag(args: []const []const u8, flag: []const u8) bool {
    for (args) |a| if (std.mem.eql(u8, a, flag)) return true;
    return false;
}

/// The canonical form of a project root, if it is safe to serve.
pub fn canonicalRoot(path: []const u8, err: *Err) Fail![]u8 {
    const root_z = try account.dupZ(path, err);
    defer rt.allocator.free(root_z);
    var out: [4096]u8 = @splat(0);
    if (account_root(root_z.ptr, &out) != 0) return err.set(403, "Unsafe root");
    return rt.allocator.dupe(u8, std.mem.sliceTo(&out, 0)) catch return err.oom();
}

pub fn resolveRoot(args: []const []const u8, err: *Err) Fail![]u8 {
    const root_z = try account.dupZ(try findOption(args, "--root", err), err);
    defer rt.allocator.free(root_z);
    var out: [4096]u8 = @splat(0);
    if (account_root(root_z.ptr, &out) != 0) return err.set(403, "Unsafe root");
    return rt.allocator.dupe(u8, std.mem.sliceTo(&out, 0)) catch return err.oom();
}

pub fn loadAuthorizationHeader(path: []const u8, err: *Err) Fail![]u8 {
    const raw = try loadFile(path, err);
    defer rt.allocator.free(raw);
    if (!std.unicode.utf8ValidateSlice(raw)) return err.set(400, "Invalid authorization file");
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const prefix = "Authorization: ";
    if (!std.mem.startsWith(u8, trimmed, prefix)) return err.set(400, "Expected Authorization header");
    return rt.allocator.dupe(u8, trimmed[prefix.len..]) catch return err.oom();
}

const RemoteNfsState = struct {
    root_dir: []const u8,
    op_url: []const u8,
    sesh_base_url: []const u8,
    authorization: []const u8,
    session: []const u8,
    http_client: *std.http.Client,
    last_renew_ms: i64 = 0,
    sync_hashes: [16]u64 = @splat(0),
    sync_times: [16]i64 = @splat(0),
    sync_slot: usize = 0,
    stop_watcher: std.atomic.Value(bool) = .init(false),
    watcher_started: bool = false,

    fn seshBaseFromOpUrl(op_url: []const u8) []const u8 {
        const trimmed = std.mem.trimEnd(u8, op_url, "/");
        if (std.mem.endsWith(u8, trimmed, "/op")) {
            return trimmed[0 .. trimmed.len - 3];
        }
        return trimmed;
    }

    fn percentEncodeRel(rel: []const u8) ?[]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(rt.allocator);
        const hex = "0123456789ABCDEF";
        for (rel) |ch| {
            const ok = (ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or
                (ch >= '0' and ch <= '9') or ch == '-' or ch == '_' or ch == '.' or ch == '~' or ch == '/';
            if (ok) {
                out.append(rt.allocator, ch) catch return null;
            } else {
                out.append(rt.allocator, '%') catch return null;
                out.append(rt.allocator, hex[(ch >> 4) & 0xF]) catch return null;
                out.append(rt.allocator, hex[ch & 0xF]) catch return null;
            }
        }
        return out.toOwnedSlice(rt.allocator) catch null;
    }

    fn callRangeLock(self: *RemoteNfsState, rel: []const u8, kind: u64, a: u64, b: u64) bool {
        var req = Message.init();
        defer req.deinit();
        req.text("operation", "range-lock");
        req.text("session", self.session);
        req.text("file", rel);
        req.number("kind", kind);
        req.number("a", a);
        req.number("b", b);
        var pbuf: [4096]u8 = undefined;
        var hbuf: [65]u8 = undefined;
        const empty_b3 = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
        const sha: []const u8 = if (rt.bufPrintZ(&pbuf, "{s}/{s}", .{ self.root_dir, rel })) |abs_z|
            if (io.hashPath(abs_z, account.frameLimit(), &hbuf)) hbuf[0..64] else empty_b3
        else |_|
            empty_b3;
        req.text("blake3", sha);
        var e: Err = .{};
        defer e.deinit();
        var resp = forwardRemote(&req, self.op_url, self.authorization, self.http_client, &e) catch return false;
        defer resp.deinit();
        return account.getNumber(resp.ptr, "status") == 200;
    }

    fn takeLockCb(ctx: *anyopaque, rel: []const u8, start: u64, length: u64) bool {
        const self: *RemoteNfsState = @ptrCast(@alignCast(ctx));
        return self.callRangeLock(rel, 1, start, length);
    }

    fn claimWholeCb(ctx: *anyopaque, rel: []const u8) bool {
        const self: *RemoteNfsState = @ptrCast(@alignCast(ctx));
        return self.callRangeLock(rel, 3, 0, 0);
    }

    fn releaseLocksCb(ctx: *anyopaque, rel: []const u8) void {
        const self: *RemoteNfsState = @ptrCast(@alignCast(ctx));
        var req = Message.init();
        defer req.deinit();
        req.text("operation", "range-release");
        req.text("session", self.session);
        req.text("file", rel);
        var e: Err = .{};
        defer e.deinit();
        if (forwardRemote(&req, self.op_url, self.authorization, self.http_client, &e)) |resp_val| {
            var resp = resp_val;
            resp.deinit();
        } else |_| {}
    }

    fn touchLocksCb(ctx: *anyopaque, rel: []const u8) void {
        const self: *RemoteNfsState = @ptrCast(@alignCast(ctx));
        const now = rt.nowMs();
        if (now - self.last_renew_ms < 10_000) return;
        self.last_renew_ms = now;
        var req = Message.init();
        defer req.deinit();
        req.text("operation", "range-renew");
        req.text("session", self.session);
        req.text("file", rel);
        var e: Err = .{};
        defer e.deinit();
        if (forwardRemote(&req, self.op_url, self.authorization, self.http_client, &e)) |resp_val| {
            var resp = resp_val;
            resp.deinit();
        } else |_| {}
    }

    fn pushFileCb(ctx: *anyopaque, rel: []const u8, data: []const u8, mode: u32) bool {
        const self: *RemoteNfsState = @ptrCast(@alignCast(ctx));
        const enc = percentEncodeRel(rel) orelse return false;
        defer rt.allocator.free(enc);
        const url = std.fmt.allocPrint(rt.allocator, "{s}/files/{s}", .{ self.sesh_base_url, enc }) catch return false;
        defer rt.allocator.free(url);
        const uri = std.Uri.parse(url) catch return false;
        var mode_buf: [16]u8 = undefined;
        const mode_str = std.fmt.bufPrint(&mode_buf, "{o}", .{mode & 0o777}) catch "644";
        var http_req = self.http_client.request(.PUT, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{
                .authorization = .{ .override = self.authorization },
                .content_type = .{ .override = "application/octet-stream" },
                .accept_encoding = .omit,
            },
            .extra_headers = &.{.{ .name = "x-coact-mode", .value = mode_str }},
        }) catch return false;
        defer http_req.deinit();

        http_req.transfer_encoding = .{ .content_length = data.len };
        var bw = http_req.sendBodyUnflushed(&.{}) catch return false;
        if (data.len > 0) bw.writer.writeAll(data) catch return false;
        bw.end() catch return false;
        if (http_req.connection) |conn| conn.flush() catch return false;

        const resp = http_req.receiveHead(&.{}) catch return false;
        const code: u16 = @intFromEnum(resp.head.status);
        return code >= 200 and code < 300;
    }

    fn deleteFileCb(ctx: *anyopaque, rel: []const u8) bool {
        const self: *RemoteNfsState = @ptrCast(@alignCast(ctx));
        const enc = percentEncodeRel(rel) orelse return false;
        defer rt.allocator.free(enc);
        const url = std.fmt.allocPrint(rt.allocator, "{s}/files/{s}", .{ self.sesh_base_url, enc }) catch return false;
        defer rt.allocator.free(url);
        const uri = std.Uri.parse(url) catch return false;
        var http_req = self.http_client.request(.DELETE, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{
                .authorization = .{ .override = self.authorization },
                .accept_encoding = .omit,
            },
        }) catch return false;
        defer http_req.deinit();
        http_req.sendBodiless() catch return false;
        const resp = http_req.receiveHead(&.{}) catch return false;
        const code: u16 = @intFromEnum(resp.head.status);
        return (code >= 200 and code < 300) or code == 404;
    }

    fn syncFileCb(ctx: *anyopaque, rel: []const u8, abs_path: [:0]const u8) void {
        const self: *RemoteNfsState = @ptrCast(@alignCast(ctx));
        const now = rt.nowMs();
        const key_hash = std.hash.Wyhash.hash(0, rel);
        for (self.sync_hashes, 0..) |h, idx| {
            if (h == key_hash and now - self.sync_times[idx] < 1500) return;
        }
        self.sync_hashes[self.sync_slot] = key_hash;
        self.sync_times[self.sync_slot] = now;
        self.sync_slot = (self.sync_slot + 1) % self.sync_hashes.len;

        const enc = percentEncodeRel(rel) orelse return;
        defer rt.allocator.free(enc);
        const url = std.fmt.allocPrint(rt.allocator, "{s}/files/{s}", .{ self.sesh_base_url, enc }) catch return;
        defer rt.allocator.free(url);
        const uri = std.Uri.parse(url) catch return;

        var hbuf: [65]u8 = undefined;
        var etag_buf: [70]u8 = undefined;
        var extra_buf: [1]std.http.Header = undefined;
        const extra_hdrs: []const std.http.Header = if (io.hashPath(abs_path, account.frameLimit(), &hbuf)) blk: {
            const etag = std.fmt.bufPrint(&etag_buf, "\"{s}\"", .{hbuf[0..64]}) catch break :blk &.{};
            extra_buf[0] = .{ .name = "if-none-match", .value = etag };
            break :blk extra_buf[0..1];
        } else &.{};

        var http_req = self.http_client.request(.GET, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{
                .authorization = .{ .override = self.authorization },
                .accept_encoding = .omit,
            },
            .extra_headers = extra_hdrs,
        }) catch return;
        defer http_req.deinit();
        http_req.sendBodiless() catch return;
        var resp = http_req.receiveHead(&.{}) catch return;
        const code: u16 = @intFromEnum(resp.head.status);
        if (code != 200) return; // 304 Not Modified or 404 untouched overlay -> keep local file

        var transfer_buf: [8192]u8 = undefined;
        const reader = resp.reader(&transfer_buf);
        const max_read = account.frameLimit();
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(rt.allocator);
        var chunk: [16384]u8 = undefined;
        while (body.items.len < max_read) {
            const want = @min(chunk.len, max_read - body.items.len);
            const n = reader.readSliceShort(chunk[0..want]) catch return;
            if (n == 0) break;
            body.appendSlice(rt.allocator, chunk[0..n]) catch return;
        }

        // Preserve write-cap (a-w) while updating the local regular file cleanly.
        var st: c.struct_stat = undefined;
        var orig_mode: c.mode_t = 0o444;
        if (c.lstat(abs_path.ptr, &st) == 0 and (st.st_mode & c.S_IFMT) == c.S_IFREG) {
            orig_mode = @intCast(st.st_mode & 0o777);
            if ((orig_mode & 0o200) == 0) _ = c.chmod(abs_path.ptr, orig_mode | 0o200);
        }
        const fd = c.open(abs_path.ptr, c.O_WRONLY | c.O_CREAT | c.O_TRUNC | c.O_NOFOLLOW, @as(c_uint, orig_mode | 0o200));
        if (fd >= 0) {
            if (body.items.len > 0) _ = io.writeAllFd(fd, body.items);
            _ = c.fchmod(fd, orig_mode);
            _ = c.close(fd);
        } else if ((orig_mode & 0o200) == 0) {
            _ = c.chmod(abs_path.ptr, orig_mode);
        }
    }

    fn isSafeOverlayRel(rel: []const u8) bool {
        if (rel.len == 0 or rel[0] == '/' or std.mem.indexOfScalar(u8, rel, 0) != null) return false;
        if (std.mem.eql(u8, rel, ".git") or std.mem.startsWith(u8, rel, ".git/")) return false;
        var it = std.mem.splitScalar(u8, rel, '/');
        while (it.next()) |seg| {
            if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        }
        return true;
    }

    fn mkdirParents(abs_path: []const u8) void {
        const parent = std.fs.path.dirname(abs_path) orelse return;
        if (parent.len == 0 or parent.len >= 4096) return;
        var buf: [4096]u8 = @splat(0);
        @memcpy(buf[0..parent.len], parent);
        var i: usize = 1;
        while (i <= parent.len) : (i += 1) {
            if (i == parent.len or buf[i] == '/') {
                const saved = buf[i];
                buf[i] = 0;
                _ = c.mkdir(@ptrCast(&buf), 0o755);
                buf[i] = saved;
            }
        }
    }

    fn pullOverlayFile(client: *std.http.Client, sesh_base_url: []const u8, authorization: []const u8, root_dir: []const u8, rel: []const u8) void {
        if (!isSafeOverlayRel(rel)) return;
        const abs = std.fmt.allocPrintSentinel(rt.allocator, "{s}/{s}", .{ root_dir, rel }, 0) catch return;
        defer rt.allocator.free(abs);
        const enc = percentEncodeRel(rel) orelse return;
        defer rt.allocator.free(enc);
        const url = std.fmt.allocPrint(rt.allocator, "{s}/files/{s}", .{ sesh_base_url, enc }) catch return;
        defer rt.allocator.free(url);
        const uri = std.Uri.parse(url) catch return;

        var hbuf: [65]u8 = undefined;
        var etag_buf: [70]u8 = undefined;
        var extra_buf: [1]std.http.Header = undefined;
        const extra_hdrs: []const std.http.Header = if (io.hashPath(abs, account.frameLimit(), &hbuf)) blk: {
            const etag = std.fmt.bufPrint(&etag_buf, "\"{s}\"", .{hbuf[0..64]}) catch break :blk &.{};
            extra_buf[0] = .{ .name = "if-none-match", .value = etag };
            break :blk extra_buf[0..1];
        } else &.{};

        var http_req = client.request(.GET, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{
                .authorization = .{ .override = authorization },
                .accept_encoding = .omit,
            },
            .extra_headers = extra_hdrs,
        }) catch return;
        defer http_req.deinit();
        http_req.sendBodiless() catch return;
        var resp = http_req.receiveHead(&.{}) catch return;
        if (@intFromEnum(resp.head.status) != 200) return;

        var transfer_buf: [8192]u8 = undefined;
        const reader = resp.reader(&transfer_buf);
        const max_read = account.frameLimit();
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(rt.allocator);
        var chunk: [16384]u8 = undefined;
        while (body.items.len < max_read) {
            const want = @min(chunk.len, max_read - body.items.len);
            const n = reader.readSliceShort(chunk[0..want]) catch return;
            if (n == 0) break;
            body.appendSlice(rt.allocator, chunk[0..n]) catch return;
        }

        mkdirParents(abs);
        var st: c.struct_stat = undefined;
        var orig_mode: c.mode_t = 0o444;
        if (c.lstat(abs.ptr, &st) == 0 and (st.st_mode & c.S_IFMT) == c.S_IFREG) {
            orig_mode = @intCast(st.st_mode & 0o777);
            if ((orig_mode & 0o200) == 0) _ = c.chmod(abs.ptr, orig_mode | 0o200);
        }
        const fd = c.open(abs.ptr, c.O_WRONLY | c.O_CREAT | c.O_TRUNC | c.O_NOFOLLOW, @as(c_uint, orig_mode | 0o200));
        if (fd >= 0) {
            if (body.items.len > 0) _ = io.writeAllFd(fd, body.items);
            _ = c.fchmod(fd, orig_mode);
            _ = c.close(fd);
        }
    }

    const WatcherArgs = struct {
        root_dir: []u8,
        sesh_base_url: []u8,
        authorization: []u8,
        stop: *std.atomic.Value(bool),
    };

    fn overlayWatcherThread(w: WatcherArgs) void {
        defer {
            rt.allocator.free(w.root_dir);
            rt.allocator.free(w.sesh_base_url);
            rt.allocator.free(w.authorization);
        }
        var tio = std.Io.Threaded.init(rt.allocator, .{});
        defer tio.deinit();
        var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
        defer client.deinit();

        const events_url = std.fmt.allocPrint(rt.allocator, "{s}/events?tail=1", .{w.sesh_base_url}) catch return;
        defer rt.allocator.free(events_url);
        const uri = std.Uri.parse(events_url) catch return;

        while (!w.stop.load(.acquire) and account_stopped() == 0) {
            var req = client.request(.GET, uri, .{
                .redirect_behavior = .unhandled,
                .keep_alive = false,
                .headers = .{
                    .authorization = .{ .override = w.authorization },
                    .accept_encoding = .omit,
                },
            }) catch {
                sleepMs(1000);
                continue;
            };
            defer req.deinit();
            req.sendBodiless() catch {
                sleepMs(1000);
                continue;
            };
            var resp = req.receiveHead(&.{}) catch {
                sleepMs(1000);
                continue;
            };
            if (@intFromEnum(resp.head.status) != 200) {
                sleepMs(2000);
                continue;
            }
            var transfer_buf: [8192]u8 = undefined;
            const reader = resp.reader(&transfer_buf);
            var line: std.ArrayList(u8) = .empty;
            defer line.deinit(rt.allocator);
            var chunk: [4096]u8 = undefined;
            while (!w.stop.load(.acquire) and account_stopped() == 0) {
                const n = reader.readSliceShort(&chunk) catch break;
                if (n == 0) break;
                for (chunk[0..n]) |byte| {
                    if (byte == '\n') {
                        if (line.items.len > 0) {
                            if (std.json.parseFromSlice(std.json.Value, rt.allocator, line.items, .{})) |parsed| {
                                defer parsed.deinit();
                                if (parsed.value == .object) {
                                    if (parsed.value.object.get("Event")) |ev| {
                                        if (ev == .object) {
                                            const tool_v = ev.object.get("tool");
                                            const res_v = ev.object.get("result");
                                            const file_v = ev.object.get("file");
                                            if (tool_v != null and tool_v.? == .string and std.mem.eql(u8, tool_v.?.string, "overlay") and
                                                res_v != null and res_v.? == .string and
                                                file_v != null and file_v.? == .string)
                                            {
                                                const rel = file_v.?.string;
                                                const res = res_v.?.string;
                                                if (std.mem.eql(u8, res, "deleted")) {
                                                    if (isSafeOverlayRel(rel)) {
                                                        if (std.fmt.allocPrintSentinel(rt.allocator, "{s}/{s}", .{ w.root_dir, rel }, 0)) |abs| {
                                                            _ = c.unlink(abs.ptr);
                                                            rt.allocator.free(abs);
                                                        } else |_| {}
                                                    }
                                                } else if (std.mem.eql(u8, res, "created") or std.mem.eql(u8, res, "modified")) {
                                                    pullOverlayFile(&client, w.sesh_base_url, w.authorization, w.root_dir, rel);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else |_| {}
                            line.clearRetainingCapacity();
                        }
                    } else if (line.items.len < 256 * 1024) {
                        line.append(rt.allocator, byte) catch break;
                    }
                }
            }
            if (!w.stop.load(.acquire)) sleepMs(1000);
        }
    }

    fn startOverlayWatcher(self: *RemoteNfsState) void {
        if (self.watcher_started) return;
        const r_dup = rt.allocator.dupe(u8, self.root_dir) catch return;
        const b_dup = rt.allocator.dupe(u8, self.sesh_base_url) catch {
            rt.allocator.free(r_dup);
            return;
        };
        const a_dup = rt.allocator.dupe(u8, self.authorization) catch {
            rt.allocator.free(r_dup);
            rt.allocator.free(b_dup);
            return;
        };
        self.stop_watcher.store(false, .release);
        if (std.Thread.spawn(.{}, overlayWatcherThread, .{WatcherArgs{
            .root_dir = r_dup,
            .sesh_base_url = b_dup,
            .authorization = a_dup,
            .stop = &self.stop_watcher,
        }})) |th| {
            th.detach();
            self.watcher_started = true;
        } else |_| {
            rt.allocator.free(r_dup);
            rt.allocator.free(b_dup);
            rt.allocator.free(a_dup);
        }
    }

    fn stopOverlayWatcher(self: *RemoteNfsState) void {
        self.stop_watcher.store(true, .release);
    }

    fn hooks(self: *RemoteNfsState) nfs.RemoteHooks {
        return .{
            .ctx = @ptrCast(self),
            .takeLock = takeLockCb,
            .claimWhole = claimWholeCb,
            .releaseLocks = releaseLocksCb,
            .touchLocks = touchLocksCb,
            .pushFile = pushFileCb,
            .deleteFile = deleteFileCb,
            .syncFile = syncFileCb,
        };
    }
};

/// The bridge: serve one agent's socket until stopped. Blocks.
pub fn serveLoop(
    root_dir: []const u8,
    socket_path: []const u8,
    uid: c_uint,
    remote_url: ?[]const u8,
    authorization: []const u8,
    control_stdin: bool,
    err: *Err,
) Fail!void {
    if (remote_url == null) try warmupDaemon(err);

    var threaded_io: ?std.Io.Threaded = null;
    var http_client: ?std.http.Client = null;
    defer {
        if (http_client) |*cl| cl.deinit();
        if (threaded_io) |*tio| tio.deinit();
    }
    if (remote_url != null) {
        threaded_io = std.Io.Threaded.init(rt.allocator, .{});
        http_client = .{ .allocator = rt.allocator, .io = threaded_io.?.io() };
    }

    const socket_z = try account.dupZ(socket_path, err);
    defer rt.allocator.free(socket_z);
    if (account.account_safe(socket_z.ptr) == 0) return err.set(403, "Unsafe or already occupied socket path");

    const listener_fd = c.socket(c.AF_UNIX, c.SOCK_STREAM, 0);
    if (listener_fd < 0) return err.set(502, "Cannot create Unix listener");
    defer _ = c.close(listener_fd);

    var addr: c.sockaddr_un = std.mem.zeroes(c.sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    if (socket_path.len >= addr.sun_path.len) return err.set(400, "Socket path too long");
    @memcpy(addr.sun_path[0..socket_path.len], socket_path);
    if (c.bind(listener_fd, @ptrCast(&addr), @sizeOf(c.sockaddr_un)) != 0)
        return err.set(502, "Cannot bind bridge socket");
    defer _ = c.unlink(socket_z.ptr);
    if (c.chmod(socket_z.ptr, 0o666) != 0) return err.set(500, "Cannot set bridge socket permissions");
    if (c.listen(listener_fd, 64) != 0) return err.set(502, "Cannot listen on bridge socket");
    setFdNonBlocking(listener_fd, true);
    account_signals();

    const session = try account.tokenAlloc(err);
    defer rt.allocator.free(session);

    var remote_nfs: ?RemoteNfsState = if (remote_url) |url| .{
        .root_dir = root_dir,
        .op_url = url,
        .sesh_base_url = RemoteNfsState.seshBaseFromOpUrl(url),
        .authorization = authorization,
        .session = session,
        .http_client = &http_client.?,
    } else null;
    defer if (remote_nfs) |*rn| rn.stopOverlayWatcher();

    const Forwarder = struct {
        root_dir: []const u8,
        session: []const u8,
        remote_url: ?[]const u8,
        authorization: []const u8,
        http_client: ?*std.http.Client,
        remote_nfs: ?*RemoteNfsState,

        fn call(self: @This(), req: *Message, e: *Err) Fail!Message {
            if (self.remote_url) |url| {
                const op = account.getText(req.ptr, "operation", 32, e) catch "";
                if (std.mem.eql(u8, op, "nfs-open")) {
                    const rn = self.remote_nfs orelse return e.set(500, "Remote NFS backend not initialized");
                    const port = nfs.openRemote(self.root_dir, self.session, rn.hooks()) catch
                        return e.set(500, "Cannot open remote-backed NFS view");
                    rn.startOverlayWatcher();
                    var resp = Message.init();
                    resp.number("ok", 1);
                    resp.number("status", 200);
                    resp.number("port", port);
                    return resp;
                }
                if (std.mem.eql(u8, op, "nfs-close")) {
                    if (self.remote_nfs) |rn| rn.stopOverlayWatcher();
                    _ = nfs.closeSession(self.session);
                    var resp = Message.init();
                    resp.number("ok", 1);
                    resp.number("status", 200);
                    return resp;
                }
                req.text("session", self.session);
                return forwardRemote(req, url, self.authorization, self.http_client.?, e);
            }
            try applyScope(req, self.root_dir, self.session, false, e);
            return callDaemon(req, e);
        }
        fn simpleOp(self: @This(), op: []const u8, e: *Err) Fail!void {
            var req = Message.init();
            defer req.deinit();
            req.text("operation", op);
            var resp = try checked(try self.call(&req, e), e);
            resp.deinit();
        }
    };
    const forwarder: Forwarder = .{
        .root_dir = root_dir,
        .session = session,
        .remote_url = remote_url,
        .authorization = authorization,
        .http_client = if (http_client != null) &http_client.? else null,
        .remote_nfs = if (remote_nfs != null) &remote_nfs.? else null,
    };

    try forwarder.simpleOp("heartbeat", err);
    var last_heartbeat = account.nowNs();
    try stdoutJson(.{ .ready = true, .session = activity.LossyStr{ .s = session } }, err);

    while (account_stopped() == 0) {
        const ctrl = account_control();
        if (ctrl == 2 and control_stdin) break;
        if (ctrl == 1) {
            try forwarder.simpleOp("conclude", err);
            stdoutLine("{\"concluded\":true}");
        }

        const now = account.nowNs();
        const hb_ns: u64 = @as(u64, @intCast(config.bridge_heartbeat_seconds)) * std.time.ns_per_s;
        if (now >= last_heartbeat and now - last_heartbeat >= hb_ns) {
            var hb_err: Err = .{};
            forwarder.simpleOp("heartbeat", &hb_err) catch {
                stderrLine(hb_err.message);
                hb_err.deinit();
            };
            last_heartbeat = account.nowNs();
        }

        var pfds: [1 + nfs.MAX_POLL]c.pollfd = undefined;
        pfds[0] = .{ .fd = listener_fd, .events = c.POLLIN, .revents = 0 };
        const nfs_n = if (remote_url != null and nfs.active()) nfs.collect(pfds[1..]) else 0;
        const pr = c.poll(&pfds, @intCast(1 + nfs_n), 10);
        if (pr > 0) {
            if (nfs_n > 0) nfs.service(pfds[1 .. 1 + nfs_n], nfs_n);
            if ((pfds[0].revents & c.POLLIN) != 0) {
                while (true) {
                    const client_fd = c.accept(listener_fd, null, null);
                    if (client_fd < 0) {
                        const e = rt.errnoVal();
                        if (e == c.EAGAIN or e == c.EWOULDBLOCK or e == c.EINTR) break;
                        return err.set(500, "Accept failed on bridge socket");
                    }
                    defer _ = c.close(client_fd);
                    setFdNonBlocking(client_fd, false);
                    setSocketTimeouts(client_fd, 10);
                    var req_err: Err = .{};
                    var response: Message = blk: {
                        if (account_peer(client_fd, uid) == 0)
                            break :blk account.errorMessage(403, "Unix peer UID is not authorized");
                        var req = recvFrame(client_fd, &req_err) catch break :blk account.errorMessage(req_err.status, req_err.message);
                        defer req.deinit();
                        break :blk forwarder.call(&req, &req_err) catch account.errorMessage(req_err.status, req_err.message);
                    };
                    req_err.deinit();
                    defer response.deinit();
                    var send_err: Err = .{};
                    sendFrame(client_fd, &response, &send_err) catch send_err.deinit();
                }
            }
        }
        if (remote_url != null and nfs.active()) nfs.tick();
    }

    if (remote_url != null) _ = nfs.closeSession(session);
    try forwarder.simpleOp("conclude", err);
    // the agent is gone: its range locks go with it, even though a turn's
    // conclude leaves them alone. An older remote may not know the operation.
    var release_err: Err = .{};
    forwarder.simpleOp("range-release", &release_err) catch release_err.deinit();
    // and so does its view of the directory
    var close_err: Err = .{};
    forwarder.simpleOp("nfs-close", &close_err) catch close_err.deinit();
}

fn cmdServe(args: []const []const u8, err: *Err) Fail!void {
    const root_dir = try resolveRoot(args, err);
    defer rt.allocator.free(root_dir);
    const socket_path = try findOption(args, "--socket", err);
    const user_z = try account.dupZ(try findOption(args, "--user", err), err);
    defer rt.allocator.free(user_z);

    const uid = account_user(user_z.ptr);
    if (uid < 0) return err.set(403, "Run as human non-root user and select a different non-root account");

    const remote_url = findOptional(args, "--remote-url");
    const header_file = findOptional(args, "--header-file");
    if (remote_url != null and header_file == null)
        return err.set(400, "Remote bridge requires human-owned --header-file");

    const authorization: []u8 = if (header_file) |hf|
        try loadAuthorizationHeader(hf, err)
    else
        (rt.allocator.alloc(u8, 0) catch return err.oom());
    defer rt.allocator.free(authorization);

    try serveLoop(root_dir, socket_path, @intCast(uid), remote_url, authorization, hasFlag(args, "--control-stdin"), err);
}

pub export fn account_serve_uid(root_path: [*:0]const u8, socket_path: [*:0]const u8, uid: c_uint) callconv(.c) c_int {
    var out: [4096]u8 = @splat(0);
    if (account_root(root_path, &out) != 0) {
        stderrLine("Unsafe root");
        return 5;
    }
    var err: Err = .{};
    serveLoop(std.mem.sliceTo(&out, 0), std.mem.span(socket_path), uid, null, "", false, &err) catch {
        defer err.deinit();
        if (err.message.len > 0) stderrLine(err.message);
        return 1;
    };
    return 0;
}

fn openBoundedFd(path_z: [*:0]const u8, limit: usize, size_out: *usize, err: *Err) Fail!c_int {
    const fd = c.open(path_z, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) return err.set(400, "Cannot read bounded regular input");
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or (st.st_mode & c.S_IFMT) != c.S_IFREG or st.st_size < 0) {
        _ = c.close(fd);
        return err.set(400, "Cannot read bounded regular input");
    }
    if (@as(u64, @intCast(st.st_size)) > limit) {
        _ = c.close(fd);
        return err.set(413, "Result exceeds 128 MiB");
    }
    size_out.* = @intCast(st.st_size);
    return fd;
}

fn narrowWindow(
    edited_fd: c_int,
    base_off: usize,
    range_len: usize,
    lo: *usize,
    hi: *usize,
    from_end: bool,
    server_hashes: []const u8,
) bool {
    if (hi.* <= lo.*) return true;
    const span = hi.* - lo.*;
    const k: usize = @min(io.hash_chunks, span);
    if (server_hashes.len != k * 16) return false;
    var local_buf: [io.hash_chunks * 16]u8 = undefined;
    const local_hashes = io.computeChunkHashes(null, edited_fd, base_off, range_len, lo.*, hi.*, from_end, &local_buf) orelse return false;
    for (0..k) |i| {
        const d_lo = lo.* + (i * span) / k;
        const d_hi = lo.* + ((i + 1) * span) / k;
        if (!std.mem.eql(u8, server_hashes[i * 16 .. (i + 1) * 16], local_hashes[i * 16 .. (i + 1) * 16])) {
            lo.* = d_lo;
            hi.* = d_hi;
            return true;
        }
    }
    lo.* = hi.*;
    return true;
}

/// Zero-disk streaming diff against the server's baseline via 1..4 compact chunk-hash rounds.
fn computeRemoteSplice(
    socket_path: []const u8,
    ticket: []const u8,
    edited_fd: c_int,
    edited_len: usize,
    req: *Message,
    err: *Err,
) Fail!void {
    var probe = Message.init();
    defer probe.deinit();
    probe.text("operation", "diff");
    probe.text("ticket", ticket);
    probe.number("want_bounds", 1);
    probe.number("edited_len", edited_len);

    var r1 = try checked(try exchange(socket_path, &probe, err), err);
    defer r1.deinit();

    const start = std.math.cast(usize, account.getNumber(r1.ptr, "start")) orelse std.math.maxInt(usize);
    const length = std.math.cast(usize, account.getNumber(r1.ptr, "length")) orelse std.math.maxInt(usize);
    const base_len = std.math.cast(usize, account.getNumber(r1.ptr, "base_len")) orelse std.math.maxInt(usize);
    if (start > base_len or length > base_len - start) return err.set(400, "Invalid proposal metadata");
    const suffix = base_len - start - length;

    const pre_sha = try account.getRawSlice(r1.ptr, "prefix_sha", 16, err);
    const suf_sha = try account.getRawSlice(r1.ptr, "suffix_sha", 16, err);
    if (edited_len < start + suffix or pre_sha.len != 16 or suf_sha.len != 16)
        return err.set(409, "Changes extend outside requested range");

    var loc_pre: [16]u8 = undefined;
    var loc_suf: [16]u8 = undefined;
    if (!io.hashFdRange16(edited_fd, 0, start, &loc_pre) or
        !io.hashFdRange16(edited_fd, edited_len - suffix, suffix, &loc_suf) or
        !std.mem.eql(u8, &loc_pre, pre_sha) or !std.mem.eql(u8, &loc_suf, suf_sha))
    {
        return err.set(409, "Changes extend outside requested range");
    }

    const old_len = length;
    const new_len = edited_len - start - suffix;
    const min_len = @min(old_len, new_len);

    if (account.getNumber(r1.ptr, "splice") != 1 or min_len <= 1024) {
        const buf = rt.allocator.alloc(u8, new_len) catch return err.oom();
        defer rt.allocator.free(buf);
        if (new_len > 0 and !io.preadAll(edited_fd, buf, start)) return err.set(400, "Cannot read bounded regular input");
        req.bytes("replacement", buf);
        return;
    }

    var p_lo: usize = 0;
    var p_hi: usize = min_len;
    var s_lo: usize = 0;
    var s_hi: usize = min_len;

    const p1 = try account.getRawSlice(r1.ptr, "p_hashes", io.hash_chunks * 16, err);
    const s1 = try account.getRawSlice(r1.ptr, "s_hashes", io.hash_chunks * 16, err);
    if (!narrowWindow(edited_fd, start, new_len, &p_lo, &p_hi, false, p1) or
        !narrowWindow(edited_fd, start, new_len, &s_lo, &s_hi, true, s1))
        return err.set(500, "Diff synchronization failed");

    while ((p_hi - p_lo > 256) or (s_hi - s_lo > 256 and s_lo < min_len - p_lo)) {
        const s_cap = min_len - p_lo;
        if (s_hi > s_cap) s_hi = s_cap;
        if (s_lo > s_hi) s_lo = s_hi;
        if (p_hi - p_lo <= 256 and s_hi - s_lo <= 256) break;

        var step = Message.init();
        defer step.deinit();
        step.text("operation", "diff");
        step.text("ticket", ticket);
        if (p_hi - p_lo > 256) {
            step.number("p_lo", p_lo);
            step.number("p_hi", p_hi);
        }
        if (s_hi - s_lo > 256) {
            step.number("s_lo", s_lo);
            step.number("s_hi", s_hi);
        }
        var reply = try checked(try exchange(socket_path, &step, err), err);
        defer reply.deinit();

        if (p_hi - p_lo > 256) {
            const ph = try account.getRawSlice(reply.ptr, "p_hashes", io.hash_chunks * 16, err);
            if (!narrowWindow(edited_fd, start, new_len, &p_lo, &p_hi, false, ph))
                return err.set(500, "Diff synchronization failed");
        }
        if (s_hi - s_lo > 256) {
            const sh = try account.getRawSlice(reply.ptr, "s_hashes", io.hash_chunks * 16, err);
            if (!narrowWindow(edited_fd, start, new_len, &s_lo, &s_hi, true, sh))
                return err.set(500, "Diff synchronization failed");
        }
    }

    const prefix = p_lo;
    const tail = @min(s_lo, min_len - prefix);
    const rep_len = new_len - prefix - tail;
    const rep = rt.allocator.alloc(u8, rep_len) catch return err.oom();
    defer rt.allocator.free(rep);
    if (rep_len > 0 and !io.preadAll(edited_fd, rep, start + prefix)) return err.set(400, "Cannot read bounded regular input");

    req.number("splice", 1);
    req.number("edit_start", prefix);
    req.number("edit_length", old_len - prefix - tail);
    req.bytes("replacement", rep);
}

fn checkHistoryError(resp: *const Message, err: *Err) Fail!void {
    var herr: Err = .{};
    defer herr.deinit();
    const hist_msg = account.getText(resp.ptr, "historyError", 4096, &herr) catch "";
    if (hist_msg.len > 0) {
        return err.setOwned(500, rt.allocator.dupe(u8, hist_msg) catch return err.set(500, "History error"));
    }
}

pub fn parsePair(text: []const u8, sep: u8, expected_msg: []const u8, err: *Err) Fail!struct { u64, u64 } {
    const idx = std.mem.indexOfScalar(u8, text, sep) orelse return err.set(400, expected_msg);
    const a = std.fmt.parseInt(u64, text[0..idx], 10) catch return err.set(400, "Invalid range");
    const b = std.fmt.parseInt(u64, text[idx + 1 ..], 10) catch return err.set(400, "Invalid range");
    return .{ a, b };
}

fn attachBlake3(args: []const []const u8, req: *Message, err: *Err) Fail!void {
    if (findOptional(args, "--base")) |base_path| {
        const base_z = try account.dupZ(base_path, err);
        defer rt.allocator.free(base_z);
        var hbuf: [65]u8 = undefined;
        if (!io.hashPath(base_z.ptr, account.frameLimit(), &hbuf)) return err.set(400, "Cannot read bounded regular input");
        req.text("blake3", hbuf[0..64]);
    } else if (findOptional(args, "--blake3")) |hash| {
        req.text("blake3", hash);
    }
}

fn runCli(args: []const []const u8, err: *Err) Fail!void {
    const operation: []const u8 = if (args.len > 1) args[1] else "";
    if (operation.len == 0 or std.mem.eql(u8, operation, "--help")) {
        stdoutLine(
            "coact serve --root DIR --user USER --socket SOCKET [--remote-url URL --header-file FILE]\n" ++
                "coact stage --socket SOCKET --path FILE --author NAME [--lines START-END] [--persistent SECONDS] [--base FILE | --blake3 HASH] [--delete | --symlink | --replace-symlink]\n" ++
                "coact commit --socket SOCKET --ticket TICKET (--file PROPOSAL | --delete) --author NAME\n" ++
                "coact mkdir --socket SOCKET --path DIR --author NAME\n" ++
                "coact lock [--socket SOCKET] --path FILE (--lines START-END | --bytes START+LENGTH | --to-eof [--from START]) [--lease SECONDS] [--author NAME] [--base FILE | --blake3 HASH]\n" ++
                "coact renew [--socket SOCKET] [--path FILE] [--lease SECONDS]\n" ++
                "coact unlock [--socket SOCKET] [--path FILE]\n" ++
                "coact mount [--socket SOCKET] --dir DIR\n" ++
                "coact unmount [--socket SOCKET] --dir DIR\n" ++
                "coact conclude --socket SOCKET\n" ++
                "coact release --socket SOCKET --ticket TICKET",
        );
        return;
    }
    if (std.mem.eql(u8, operation, "serve")) return cmdServe(args, err);

    // lock, renew and unlock run inside an agent's sandbox, which hands it its
    // own bridge socket through the environment
    const is_range_cmd = std.mem.eql(u8, operation, "lock") or std.mem.eql(u8, operation, "renew") or
        std.mem.eql(u8, operation, "unlock") or std.mem.eql(u8, operation, "mount") or
        std.mem.eql(u8, operation, "unmount");
    const socket_path = if (is_range_cmd)
        (findOptional(args, "--socket") orelse envSocket() orelse
            return err.set(400, "Missing --socket (or ALOCK_SOCKET)"))
    else
        try findOption(args, "--socket", err);
    var req = Message.init();
    defer req.deinit();
    const wire_op: []const u8 = if (std.mem.eql(u8, operation, "stage"))
        "lock"
    else if (std.mem.eql(u8, operation, "lock"))
        "range-lock"
    else if (std.mem.eql(u8, operation, "renew"))
        "range-renew"
    else if (std.mem.eql(u8, operation, "unlock"))
        "range-release"
    else if (std.mem.eql(u8, operation, "mount"))
        "nfs-open"
    else if (std.mem.eql(u8, operation, "unmount"))
        "nfs-close"
    else
        operation;
    req.text("operation", wire_op);

    if (std.mem.eql(u8, operation, "mount") or std.mem.eql(u8, operation, "unmount")) {
        const dir_z = try account.dupZ(try findOption(args, "--dir", err), err);
        defer rt.allocator.free(dir_z);
        if (std.mem.eql(u8, operation, "mount")) {
            const port = try mountView(socket_path, dir_z, err);
            try stdoutJson(.{ .ok = true, .port = port }, err);
        } else {
            try unmountView(socket_path, dir_z, false, err);
            stdoutLine("{\"ok\":true}");
        }
        return;
    }

    if (std.mem.eql(u8, operation, "lock")) {
        req.text("file", try findOption(args, "--path", err));
        if (findOptional(args, "--author")) |name| req.text("author", name);
        var kind: u64 = 0;
        var a: u64 = 0;
        var b: u64 = 0;
        if (findOptional(args, "--lines")) |lines| {
            kind = 2; // LOCK_REQ_LINES
            a, b = try parsePair(lines, '-', "Expected --lines START-END", err);
        } else if (findOptional(args, "--bytes")) |span| {
            kind = 1; // LOCK_REQ_BYTES
            a, b = try parsePair(span, '+', "Expected --bytes START+LENGTH", err);
        } else if (hasFlag(args, "--to-eof")) {
            kind = 3; // LOCK_REQ_TO_EOF
            a = std.fmt.parseInt(u64, findOptional(args, "--from") orelse "0", 10) catch return err.set(400, "Invalid --from");
        } else {
            return err.set(400, "Expected --lines START-END, --bytes START+LENGTH or --to-eof [--from START]");
        }
        req.number("kind", kind);
        req.number("a", a);
        req.number("b", b);
        if (findOptional(args, "--lease")) |secs| {
            req.number("lease_seconds", std.fmt.parseInt(u64, secs, 10) catch return err.set(400, "Invalid --lease"));
        }
        try attachBlake3(args, &req, err);

        var response = try checked(try exchange(socket_path, &req, err), err);
        defer response.deinit();
        try stdoutJson(.{
            .ok = true,
            .lock = account.getNumber(response.ptr, "lock"),
            .byte_start = account.getNumber(response.ptr, "byte_start"),
            .length = account.getNumber(response.ptr, "length"),
            .to_eof = account.getNumber(response.ptr, "to_eof") != 0,
            .lease_seconds = account.getNumber(response.ptr, "lease_seconds"),
            .blake3 = activity.LossyStr{ .s = try account.getText(response.ptr, "blake3", 64, err) },
        }, err);
        return;
    }

    if (std.mem.eql(u8, operation, "renew") or std.mem.eql(u8, operation, "unlock")) {
        if (findOptional(args, "--path")) |p| req.text("file", p);
        if (findOptional(args, "--lease")) |secs| {
            req.number("lease_seconds", std.fmt.parseInt(u64, secs, 10) catch return err.set(400, "Invalid --lease"));
        }
        var response = try checked(try exchange(socket_path, &req, err), err);
        defer response.deinit();
        if (std.mem.eql(u8, operation, "renew")) {
            try stdoutJson(.{ .ok = true, .renewed = account.getNumber(response.ptr, "renewed") }, err);
        } else {
            try stdoutJson(.{ .ok = true, .released = account.getNumber(response.ptr, "released") }, err);
        }
        return;
    }

    if (std.mem.eql(u8, operation, "mkdir")) {
        req.text("file", try findOption(args, "--path", err));
        req.text("author", try findOption(args, "--author", err));
        var response = try checked(try exchange(socket_path, &req, err), err);
        defer response.deinit();
        try checkHistoryError(&response, err);
        stdoutLine("{\"ok\":true}");
        return;
    }

    if (std.mem.eql(u8, operation, "stage")) {
        req.text("file", try findOption(args, "--path", err));
        req.text("author", try findOption(args, "--author", err));
        const ls, const le = try parsePair(findOptional(args, "--lines") orelse "1-2147483647", '-', "Expected --lines START-END", err);
        req.number("line_start", ls);
        req.number("line_end", le);

        if (hasFlag(args, "--delete")) req.number("delete", 1);
        if (hasFlag(args, "--replace-symlink")) req.number("replace_symlink", 1);
        if (hasFlag(args, "--symlink")) {
            req.number("replace_symlink", 1);
            req.number("make_symlink", 1);
        }
        if (findOptional(args, "--persistent")) |ttl_s| {
            req.number("persistent_seconds", std.fmt.parseInt(u64, ttl_s, 10) catch return err.set(400, "Invalid persistent lease"));
        }
        try attachBlake3(args, &req, err);

        var response = try checked(try exchange(socket_path, &req, err), err);
        defer response.deinit();

        const data = try account.getRawSlice(response.ptr, "content", account.contentLimit(), err);
        const proposal = try writeTemporary(data, err);
        defer rt.allocator.free(proposal);

        try stdoutJson(.{
            .ticket = activity.LossyStr{ .s = try account.getText(response.ptr, "ticket", 48, err) },
            .file = activity.LossyStr{ .s = proposal },
            .blake3 = activity.LossyStr{ .s = try account.getText(response.ptr, "blake3", 64, err) },
        }, err);
        return;
    }

    if (std.mem.eql(u8, operation, "commit")) {
        const ticket = try findOption(args, "--ticket", err);
        req.text("ticket", ticket);
        req.text("author", try findOption(args, "--author", err));
        req.number("compact_reply", 1);

        var proposal_opt: ?[]const u8 = null;
        if (hasFlag(args, "--delete")) {
            req.number("delete", 1);
        } else {
            const proposal = try findOption(args, "--file", err);
            proposal_opt = proposal;
            const prop_z = try account.dupZ(proposal, err);
            defer rt.allocator.free(prop_z);
            var edited_len: usize = 0;
            const edited_fd = try openBoundedFd(prop_z.ptr, account.contentLimit(), &edited_len, err);
            defer _ = c.close(edited_fd);
            try computeRemoteSplice(socket_path, ticket, edited_fd, edited_len, &req, err);
        }

        var response = try checked(try exchange(socket_path, &req, err), err);
        defer response.deinit();

        if (proposal_opt) |proposal| {
            if (account.getNumber(response.ptr, "unchanged") == 0) {
                const new_content = try account.getRawSlice(response.ptr, "content", account.contentLimit(), err);
                try saveFile(proposal, new_content, true, err);
            }
        }
        try checkHistoryError(&response, err);
        try stdoutJson(.{
            .ok = true,
            .bytes_written = account.getNumber(response.ptr, "bytes_written"),
            .cloned = account.getNumber(response.ptr, "cloned") != 0,
        }, err);
        return;
    }

    if (std.mem.eql(u8, operation, "release")) {
        req.text("ticket", try findOption(args, "--ticket", err));
    }
    var ok_m = try checked(try exchange(socket_path, &req, err), err);
    ok_m.deinit();
    stdoutLine("{\"ok\":true}");
}

pub export fn account_cli(argc: c_int, argv: [*c][*c]const u8) callconv(.c) c_int {
    const count: usize = if (argc > 0) @intCast(argc) else 0;
    const args = rt.allocator.alloc([]const u8, count) catch return 1;
    defer rt.allocator.free(args);
    for (0..count) |i| args[i] = rt.cstrSlice(argv[i]);

    var err: Err = .{};
    if (runCli(args, &err)) |_| {
        return 0;
    } else |_| {
        defer err.deinit();
        if (err.message.len > 0) stderrLine(err.message);
        return switch (err.status) {
            409 => 3,
            422 => 4,
            403 => 5,
            400 => 2,
            else => 1,
        };
    }
}
