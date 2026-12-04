//! Native Zig `coact watch` live activity viewer (replaces the external Go `awatch` binary).
//!
//! Usage:
//!   coact watch sesh --id <ID> [--token <32-HEX>] [--json]
//!   coact watch [--json]              (auto-detects enclosing linked sesh, or watches local activity)
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const account = @import("account.zig");
const config = @import("config.zig");
const sesh = @import("sesh.zig");

const SignalHandler = ?*const align(1) fn (c_int) callconv(.c) void;
extern "c" fn signal(sig: c_int, handler: SignalHandler) callconv(.c) SignalHandler;

var g_stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

fn onSig(_: c_int) callconv(.c) void {
    g_stop.store(true, .release);
    c._exit(0);
}

fn writeOut(s: []const u8) void {
    if (s.len == 0) return;
    _ = c.write(c.STDOUT_FILENO, s.ptr, s.len);
}

fn writeErr(s: []const u8) void {
    if (s.len == 0) return;
    _ = c.write(c.STDERR_FILENO, s.ptr, s.len);
}

fn sleepMs(ms: u64) void {
    var rem: u64 = ms;
    while (rem > 0 and !g_stop.load(.acquire)) {
        const step: u64 = @min(rem, 100);
        const ts: c.struct_timespec = .{
            .tv_sec = 0,
            .tv_nsec = @intCast(step * 1_000_000),
        };
        _ = c.nanosleep(&ts, null);
        rem -= step;
    }
}

fn jsonStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn jsonInt(obj: std.json.ObjectMap, key: []const u8) ?i64 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .integer => |n| n,
        else => null,
    };
}

fn formatNowHms(buf: *[16]u8) []const u8 {
    const t: c.time_t = c.time(null);
    var tm: c.struct_tm = undefined;
    if (c.localtime_r(&t, &tm) != null) {
        return std.fmt.bufPrint(buf, "{d:0>2}:{d:0>2}:{d:0>2}", .{
            @as(u32, @intCast(@max(0, tm.tm_hour))),
            @as(u32, @intCast(@max(0, tm.tm_min))),
            @as(u32, @intCast(@max(0, tm.tm_sec))),
        }) catch "00:00:00";
    }
    return "00:00:00";
}

fn renderEvent(line: []const u8, is_tty: bool, raw_json: bool, last_epoch: *std.ArrayList(u8), last_seq: *i64) void {
    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    if (trimmed.len == 0) return;

    if (raw_json) {
        writeOut(trimmed);
        writeOut("\n");
        return;
    }

    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, trimmed, .{}) catch {
        writeOut(trimmed);
        writeOut("\n");
        return;
    };
    defer parsed.deinit();
    if (parsed.value != .object) return;
    const obj = parsed.value.object;

    // Track cursor for lossless reconnect
    if (obj.get("Cursor")) |cur_val| {
        if (cur_val == .object) {
            if (jsonStr(cur_val.object, "Epoch")) |ep| {
                last_epoch.clearRetainingCapacity();
                last_epoch.appendSlice(rt.allocator, ep) catch {};
            }
            if (jsonInt(cur_val.object, "Seq")) |sq| {
                if (sq > last_seq.*) last_seq.* = sq;
            }
        }
    }

    const dim = if (is_tty) "\x1b[2m" else "";
    const reset = if (is_tty) "\x1b[0m" else "";
    const green = if (is_tty) "\x1b[32m" else "";
    const cyan = if (is_tty) "\x1b[36m" else "";
    const yellow = if (is_tty) "\x1b[33m" else "";
    const magenta = if (is_tty) "\x1b[35m" else "";

    var tbuf: [16]u8 = undefined;
    const hms = formatNowHms(&tbuf);

    var out: [4096]u8 = undefined;
    if (jsonStr(obj, "Status")) |st| {
        if (std.fmt.bufPrint(&out, "{s}{s}{s} {s}●{s} {s}\n", .{ dim, hms, reset, green, reset, st })) |s| {
            writeOut(s);
        } else |_| {}
        return;
    }

    if (obj.get("Event")) |ev_val| {
        if (ev_val == .object) {
            const ev = ev_val.object;
            const op = jsonStr(ev, "Op") orelse jsonStr(ev, "Kind") orelse jsonStr(ev, "Tool") orelse "event";
            const actor = jsonStr(ev, "Actor") orelse jsonStr(ev, "Author") orelse jsonStr(ev, "Agent") orelse "peer";
            const path = jsonStr(ev, "Path") orelse jsonStr(ev, "File") orelse "";
            const detail = jsonStr(ev, "Detail") orelse jsonStr(ev, "Summary") orelse jsonStr(ev, "Message") orelse "";
            const color = if (std.mem.indexOf(u8, op, "commit") != null)
                green
            else if (std.mem.indexOf(u8, op, "lock") != null)
                yellow
            else if (std.mem.indexOf(u8, op, "write") != null or std.mem.indexOf(u8, op, "edit") != null)
                cyan
            else
                magenta;

            if (path.len > 0 and detail.len > 0) {
                if (std.fmt.bufPrint(&out, "{s}{s}{s} {s}{s:<10}{s} {s}{s}{s}  {s}  {s}{s}{s}\n", .{
                    dim, hms, reset, color, op, reset, cyan, actor, reset, path, dim, detail, reset,
                })) |s| writeOut(s) else |_| {}
            } else if (path.len > 0) {
                if (std.fmt.bufPrint(&out, "{s}{s}{s} {s}{s:<10}{s} {s}{s}{s}  {s}\n", .{
                    dim, hms, reset, color, op, reset, cyan, actor, reset, path,
                })) |s| writeOut(s) else |_| {}
            } else {
                if (std.fmt.bufPrint(&out, "{s}{s}{s} {s}{s:<10}{s} {s}{s}{s}  {s}\n", .{
                    dim, hms, reset, color, op, reset, cyan, actor, reset, detail,
                })) |s| writeOut(s) else |_| {}
            }
            return;
        }
    }

    // Fallback: print compact fields if present
    if (jsonStr(obj, "Message")) |m| {
        if (std.fmt.bufPrint(&out, "{s}{s}{s} {s}\n", .{ dim, hms, reset, m })) |s| writeOut(s) else |_| {}
    }
}

fn watchRemoteStream(watch_url: []const u8, token: []const u8, join_token: ?[]const u8, raw_json: bool) c_int {
    const is_tty = c.isatty(c.STDOUT_FILENO) != 0;
    const bold = if (is_tty) "\x1b[1m" else "";
    const dim = if (is_tty) "\x1b[2m" else "";
    const reset = if (is_tty) "\x1b[0m" else "";

    if (!raw_json) {
        var hdr: [512]u8 = undefined;
        if (std.fmt.bufPrint(&hdr, "{s}coact watch{s} {s}— streaming {s} (Ctrl-C to quit){s}\n", .{
            bold, reset, dim, watch_url, reset,
        })) |s| writeOut(s) else |_| {}
    }

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    const auth_hdr = if (token.len > 0)
        std.fmt.allocPrint(rt.allocator, "Bearer {s}", .{token}) catch return 1
    else
        null;
    defer if (auth_hdr) |h| rt.allocator.free(h);

    var last_epoch: std.ArrayList(u8) = .empty;
    defer last_epoch.deinit(rt.allocator);
    var last_seq: i64 = 0;

    var line_buf: std.ArrayList(u8) = .empty;
    defer line_buf.deinit(rt.allocator);

    var attempt: u32 = 0;
    while (!g_stop.load(.acquire)) {
        attempt += 1;
        const req_url = if (last_epoch.items.len > 0 and last_seq > 0) blk: {
            const sep: []const u8 = if (std.mem.indexOfScalar(u8, watch_url, '?') != null) "&" else "?";
            break :blk std.fmt.allocPrint(rt.allocator, "{s}{s}after_epoch={s}&after_seq={d}", .{
                watch_url, sep, last_epoch.items, last_seq,
            }) catch return 1;
        } else rt.allocator.dupe(u8, watch_url) catch return 1;
        defer rt.allocator.free(req_url);

        const uri = std.Uri.parse(req_url) catch {
            writeErr("coact watch: invalid watch URL\n");
            return 1;
        };

        var extra_buf: [1]std.http.Header = undefined;
        const extra_hdrs: []const std.http.Header = if (join_token) |jt| blk: {
            extra_buf[0] = .{ .name = "x-coact-join-token", .value = jt };
            break :blk extra_buf[0..1];
        } else &.{};

        var req = client.request(.GET, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{
                .authorization = if (auth_hdr) |ah| .{ .override = ah } else .omit,
                .accept_encoding = .omit,
            },
            .extra_headers = extra_hdrs,
        }) catch {
            if (g_stop.load(.acquire)) break;
            if (!raw_json and attempt == 1) writeErr("coact watch: connection failed, retrying...\n");
            sleepMs(2000);
            continue;
        };

        const ok_send = blk: {
            req.sendBodiless() catch break :blk false;
            break :blk true;
        };
        if (!ok_send) {
            req.deinit();
            if (g_stop.load(.acquire)) break;
            sleepMs(2000);
            continue;
        }

        var resp = req.receiveHead(&.{}) catch {
            req.deinit();
            if (g_stop.load(.acquire)) break;
            sleepMs(2000);
            continue;
        };
        const status_code: u16 = @intFromEnum(resp.head.status);
        if (status_code == 401 or status_code == 403 or status_code == 404) {
            req.deinit();
            var ebuf: [128]u8 = undefined;
            if (std.fmt.bufPrint(&ebuf, "coact watch: server returned HTTP {d}\n", .{status_code})) |m|
                writeErr(m)
            else |_| {}
            return 1;
        }
        if (status_code < 200 or status_code >= 300) {
            req.deinit();
            sleepMs(2000);
            continue;
        }

        attempt = 0;
        var transfer_buf: [8192]u8 = undefined;
        const reader = resp.reader(&transfer_buf);
        var chunk: [4096]u8 = undefined;
        line_buf.clearRetainingCapacity();

        while (!g_stop.load(.acquire)) {
            const n = reader.readSliceShort(&chunk) catch break;
            if (n == 0) break;
            var start: usize = 0;
            for (chunk[0..n], 0..) |ch, idx| {
                if (ch == '\n') {
                    line_buf.appendSlice(rt.allocator, chunk[start..idx]) catch break;
                    renderEvent(line_buf.items, is_tty, raw_json, &last_epoch, &last_seq);
                    line_buf.clearRetainingCapacity();
                    start = idx + 1;
                }
            }
            if (start < n) {
                line_buf.appendSlice(rt.allocator, chunk[start..n]) catch {};
            }
        }
        req.deinit();
        if (!g_stop.load(.acquire)) sleepMs(1500);
    }
    return 0;
}

fn watchLocalDgram(raw_json: bool) c_int {
    const is_tty = c.isatty(c.STDOUT_FILENO) != 0;
    const sock_path = config.awatch_sock;
    const fd = c.socket(c.AF_UNIX, c.SOCK_DGRAM, 0);
    if (fd < 0) {
        writeErr("coact watch: cannot open local activity socket\n");
        return 1;
    }
    defer _ = c.close(fd);

    _ = c.unlink(sock_path.ptr);
    var addr: c.struct_sockaddr_un = std.mem.zeroes(c.struct_sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    if (sock_path.len >= addr.sun_path.len) {
        writeErr("coact watch: socket path too long\n");
        return 1;
    }
    @memcpy(addr.sun_path[0..sock_path.len], sock_path);
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(c.struct_sockaddr_un)) != 0) {
        writeErr("coact watch: failed to bind local activity socket (another watcher running?)\n");
        return 1;
    }
    defer _ = c.unlink(sock_path.ptr);

    if (!raw_json) {
        var hdr: [256]u8 = undefined;
        if (std.fmt.bufPrint(&hdr, "coact watch — listening for local activity on {s} (Ctrl-C to quit)\n", .{sock_path})) |s|
            writeOut(s)
        else |_| {}
    }

    var last_epoch: std.ArrayList(u8) = .empty;
    defer last_epoch.deinit(rt.allocator);
    var last_seq: i64 = 0;

    var buf: [16384]u8 = undefined;
    var pfd = [_]c.struct_pollfd{.{ .fd = fd, .events = c.POLLIN, .revents = 0 }};
    while (!g_stop.load(.acquire)) {
        const pr = c.poll(&pfd, 1, 200);
        if (pr <= 0) continue;
        const n = c.recv(fd, &buf, buf.len, 0);
        if (n <= 0) continue;
        renderEvent(buf[0..@intCast(n)], is_tty, raw_json, &last_epoch, &last_seq);
    }
    return 0;
}

pub fn cliWatch(argc: c_int, argv: [*c][*c]u8) c_int {
    g_stop.store(false, .release);
    _ = signal(c.SIGINT, onSig);
    _ = signal(c.SIGTERM, onSig);

    const count: usize = if (argc > 0) @intCast(argc) else 0;
    const args = rt.allocator.alloc([]const u8, count) catch return 1;
    defer rt.allocator.free(args);
    var raw_json = false;
    for (0..count) |i| {
        args[i] = rt.cstrSlice(argv[i]);
        if (std.mem.eql(u8, args[i], "--json")) raw_json = true;
    }

    var watch_err: account.Err = .{};
    defer watch_err.deinit();
    var remote_cfg = sesh.maybePrepareWatchSesh(args, &watch_err) catch {
        writeErr("coact watch: ");
        writeErr(watch_err.message);
        writeErr("\n");
        return 1;
    };
    defer if (remote_cfg) |*cfg| cfg.deinit();

    if (remote_cfg) |cfg| {
        return watchRemoteStream(cfg.watch_url, cfg.token, cfg.join_token, raw_json);
    }

    // If invoked inside a linked sesh directory with plain `coact watch`, auto-watch that sesh!
    var cwd_buf: [4096]u8 = undefined;
    if (c.getcwd(&cwd_buf, cwd_buf.len) != null) {
        const cwd_raw = std.mem.sliceTo(&cwd_buf, 0);
        if (sesh.findEnclosingSesh(cwd_raw)) |found| {
            var s = found;
            defer s.deinit();
            var tok_err: account.Err = .{};
            defer tok_err.deinit();
            const tok = sesh.resolveTokenForServer(s.server, &tok_err) catch "";
            defer if (tok.len > 0) rt.allocator.free(tok);
            const url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/events", .{ s.server, s.sesh_id }) catch return 1;
            defer rt.allocator.free(url);
            return watchRemoteStream(url, tok, null, raw_json);
        }
    }

    return watchLocalDgram(raw_json);
}
