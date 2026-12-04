const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const account = @import("account.zig");
const run = @import("run.zig");
const sesh = @import("sesh.zig");
const activity = @import("activity.zig");
const io = @import("account_io.zig");
const watch = @import("watch.zig");

const Message = account.Message;

fn writeErr(msg: []const u8) void {
    _ = io.writeAllFd(c.STDERR_FILENO, msg);
}

fn writeJsonLine(val: anytype) void {
    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer out.deinit();
    std.json.Stringify.value(val, .{ .emit_null_optional_fields = false }, &out.writer) catch return;
    out.writer.writeByte('\n') catch return;
    _ = io.writeAllFd(c.STDOUT_FILENO, out.written());
}

fn resolveParentAndName(path: []const u8, out: []u8, reject_dots: bool) bool {
    const slash = std.mem.lastIndexOfScalar(u8, path, '/');
    const name = if (slash) |s| path[s + 1 ..] else path;
    if (name.len == 0) return false;
    if (reject_dots and (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, ".."))) return false;

    var dir_buf: [4096]u8 = undefined;
    const dir_z: [*:0]const u8 = if (slash) |s|
        (if (s == 0) "/" else (rt.bufPrintZ(&dir_buf, "{s}", .{path[0..s]}) catch return false).ptr)
    else
        ".";
    var parent: [4096]u8 = undefined;
    if (c.realpath(dir_z, &parent) == null) return false;
    _ = rt.bufPrintZ(out, "{s}/{s}", .{ std.mem.sliceTo(&parent, 0), name }) catch return false;
    return true;
}

export fn resolve_path(path: [*c]const u8, resolved: [*c]u8, size: usize) [*c]const u8 {
    if (size == 0) return resolved;
    const dst = resolved[0..size];
    var tmp: [4096]u8 = undefined;
    if (c.realpath(path, &tmp) != null) {
        const s = std.mem.sliceTo(&tmp, 0);
        if (s.len < size) {
            rt.copyStrZ(dst, s);
            return resolved;
        }
    }
    const p = rt.cstrSlice(path);
    if (resolveParentAndName(p, dst, false)) return resolved;
    if (p.len > 0 and p[0] == '/') {
        rt.copyStrZ(dst, p);
    } else {
        var cwd: [4096]u8 = undefined;
        if (c.getcwd(&cwd, cwd.len) != null) {
            _ = rt.bufPrintZ(dst, "{s}/{s}", .{ std.mem.sliceTo(&cwd, 0), p }) catch rt.copyStrZ(dst, p);
        } else {
            rt.copyStrZ(dst, p);
        }
    }
    return resolved;
}

fn usage() void {
    writeErr(
        "usage:\n" ++
            "  coact -p            [--] <command> [args...]\n" ++
            "  coact login\n" ++
            "  coact connect       <github|gitlab> [--token TOKEN] [--server URL]\n" ++
            "  coact sesh new      [dir] [--repo github:owner/repo] [--branch NAME] [--private] [--server URL] [--exclude NAME]\n" ++
            "  coact sesh create   [dir] [--repo github:owner/repo] [--branch NAME] [--private] [--server URL] [--exclude NAME]\n" ++
            "  coact sesh join     (<sesh-url-or-id> | --id <ID>) [--token <32-HEX>] [--dir DIR] [--server URL] [-- <cmd> [args...]]\n" ++
            "  coact sesh [--id <ID>] invite <@vanity|github:user|gitlab:user|nest:user>\n" ++
            "  coact sesh [--id <ID>] git <commit -m MSG | status | log | diff | ...>\n" ++
            "  coact sesh sync     [--dir DIR] [--server URL]\n" ++
            "  coact sesh leave    [--dir DIR]\n" ++
            "  coact billing       [--server URL]\n" ++
            "  coact serve        --root <dir> --user <user> --socket <path> [--remote-url <url> --header-file <file>]\n" ++
            "  coact stage         --socket <path> --path <file> --author <name> [--lines <start>-<end>] [--persistent <sec>] [--base <file> | --blake3 <hash>] [--delete | --symlink | --replace-symlink]\n" ++
            "  coact commit        --socket <path> --ticket <ticket> (--file <proposal> | --delete) --author <name>\n" ++
            "  coact release       --socket <path> --ticket <ticket>\n" ++
            "  coact lock          [--socket <path>] --path <file> (--lines <start>-<end> | --bytes <start>+<length> | --to-eof [--from <start>]) [--lease <sec>] [--author <name>] [--base <file> | --blake3 <hash>]\n" ++
            "  coact renew         [--socket <path>] [--path <file>] [--lease <sec>]\n" ++
            "  coact unlock        [--socket <path>] [--path <file>]\n" ++
            "  coact mount         [--socket <path>] --dir <mountpoint>\n" ++
            "  coact unmount       [--socket <path>] --dir <mountpoint>\n" ++
            "  coact conclude      --socket <path>\n" ++
            "  coact mkdir         [--socket <path>] --path <dir> --author <name>\n" ++
            "  coact stage         --file <path> --lines <start>-<end> --agent <id> [--delete | --to <path>]\n" ++
            "  coact commit        --file <path> --stage <temp-path> --agent <id> --author <name>\n" ++
            "  coact release       --agent <id> [--file <path> [--stage <temp-path>]]\n" ++
            "  coact history       --file <path> [--retry]\n" ++
            "  coact status        [--file <path>]\n" ++
            "  coact events        [--ensure]\n" ++
            "  coact watch         [sesh --id <ID> [--server URL] [--token <32-HEX>]] [args...]\n",
    );
}

export fn arg_get(argc: c_int, argv: [*c][*c]u8, flag: [*c]const u8) [*c]const u8 {
    const target = rt.cstrSlice(flag);
    const n: usize = if (argc > 1) @intCast(argc - 1) else 0;
    for (0..n) |i| {
        if (std.mem.eql(u8, rt.cstrSlice(argv[i]), target)) return argv[i + 1];
    }
    return null;
}

export fn arg_has(argc: c_int, argv: [*c][*c]u8, flag: [*c]const u8) c_int {
    const target = rt.cstrSlice(flag);
    const n: usize = if (argc > 0) @intCast(argc) else 0;
    for (1..n) |i| {
        if (std.mem.eql(u8, rt.cstrSlice(argv[i]), target)) return 1;
    }
    return 0;
}

export fn json_escape(src: [*c]const u8, dst: [*c]u8, dstsz: usize) void {
    if (dstsz == 0) return;
    const s = rt.cstrSlice(src);
    var j: usize = 0;
    for (s) |ch| {
        if (j + 2 >= dstsz) break;
        const esc: ?u8 = switch (ch) {
            '"', '\\' => ch,
            '\n' => 'n',
            '\r' => 'r',
            '\t' => 't',
            else => null,
        };
        if (esc) |e| {
            dst[j] = '\\';
            dst[j + 1] = e;
            j += 2;
        } else if (ch >= 0x20) {
            dst[j] = ch;
            j += 1;
        }
    }
    dst[j] = 0;
}

const RangeArgs = struct {
    file: [4096]u8 = @splat(0),
    agent: []const u8 = "",
    line_start: u32 = 0,
    line_end: u32 = 0,
};

fn parseRangeArgs(argc: c_int, argv: [*c][*c]u8, cmd: []const u8, args: *RangeArgs) bool {
    const file = arg_get(argc, argv, "--file");
    const lines = arg_get(argc, argv, "--lines");
    const agent = arg_get(argc, argv, "--agent");
    if (file == null or lines == null or agent == null) {
        var buf: [128]u8 = undefined;
        writeErr(std.fmt.bufPrint(&buf, "coact {s}: missing required args\n", .{cmd}) catch "coact: missing required args\n");
        return false;
    }
    const ls = rt.cstrSlice(lines);
    const dash = std.mem.indexOfScalar(u8, ls, '-') orelse return false;
    args.line_start = std.fmt.parseInt(u32, ls[0..dash], 10) catch return false;
    args.line_end = std.fmt.parseInt(u32, ls[dash + 1 ..], 10) catch return false;
    args.agent = rt.cstrSlice(agent);
    _ = resolve_path(file, &args.file, args.file.len);
    return true;
}

fn daemonRequest(sock_path: [*:0]const u8, req_in: Message) ?*c.DtobValue {
    var req = req_in;
    defer req.deinit();
    const fd = c.ipc_connect(sock_path);
    if (fd < 0) {
        writeErr("coact: cannot connect to daemon\n");
        return null;
    }
    defer _ = c.close(fd);

    var enc_len: usize = 0;
    const enc = c.dtob_encode_wire(req.ptr, &enc_len) orelse return null;
    defer c.free(enc);
    if (c.ipc_send(fd, enc, enc_len) != 0) return null;

    var resp_len: usize = 0;
    const resp_data = c.ipc_recv(fd, &resp_len) orelse return null;
    defer c.free(resp_data);
    return c.dtob_decode(resp_data, resp_len);
}

fn makeRequest(cmd: []const u8, file: ?[]const u8, agent: ?[]const u8) Message {
    var m = Message.init();
    m.text("cmd", cmd);
    if (file) |f| m.text("file", f);
    if (agent) |a| m.text("agent", a);
    return m;
}

fn makeRangeRequest(cmd: []const u8, args: *const RangeArgs) Message {
    var m = makeRequest(cmd, std.mem.sliceTo(&args.file, 0), args.agent);
    m.number("line_start", args.line_start);
    m.number("line_end", args.line_end);
    return m;
}

fn respOk(resp: ?*c.DtobValue) bool {
    return resp != null and c.dtob_kvset_uint(resp, "ok") == 1;
}

fn respStr(resp: ?*c.DtobValue, key: [*:0]const u8, buf: []u8) []const u8 {
    buf[0] = 0;
    _ = c.dtob_kvset_str(resp, key, buf.ptr, buf.len);
    return std.mem.sliceTo(buf, 0);
}

fn finishResponse(resp: ?*c.DtobValue) c_int {
    if (resp == null) return 1;
    defer c.dtob_free(resp);
    const ok = respOk(resp);
    var buf: [512]u8 = undefined;
    const hist_err = respStr(resp, "historyError", &buf);
    if (ok and hist_err.len > 0) {
        writeErr("coact: ");
        writeErr(hist_err);
        writeErr("\n");
        return 1;
    }
    if (!ok) {
        writeErr("coact: ");
        writeErr(respStr(resp, "error", &buf));
        writeErr("\n");
        return 1;
    }
    if (c.dtob_kvset_get(resp, "bytes_written") != null) {
        writeJsonLine(.{
            .ok = true,
            .bytes_written = c.dtob_kvset_uint(resp, "bytes_written"),
            .cloned = c.dtob_kvset_uint(resp, "cloned") != 0,
        });
    } else {
        _ = io.writeAllFd(c.STDOUT_FILENO, "{\"ok\":true}\n");
    }
    return 0;
}

fn printStatusJson(resp: *c.DtobValue) void {
    var file_buf: [4096]u8 = undefined;
    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer, .options = .{ .emit_null_optional_fields = false } };
    jw.beginObject() catch return;
    jw.objectField("ok") catch return;
    jw.write(true) catch return;
    jw.objectField("file") catch return;
    jw.write(activity.LossyStr{ .s = respStr(resp, "file", &file_buf) }) catch return;
    jw.objectField("locks") catch return;
    jw.beginArray() catch return;
    if (c.dtob_kvset_get(resp, "locks")) |locks| {
        for (0..locks.*.num_elements) |i| {
            const e = locks.*.elements[i].data.val;
            var agent_buf: [128]u8 = undefined;
            var lf_buf: [4096]u8 = undefined;
            const lf = respStr(e, "file", &lf_buf);
            jw.write(.{
                .lock = c.dtob_kvset_int(e, "lock"),
                .agent = activity.LossyStr{ .s = respStr(e, "agent", &agent_buf) },
                .line_start = c.dtob_kvset_uint(e, "line_start"),
                .line_end = c.dtob_kvset_uint(e, "line_end"),
                .byte_start = c.dtob_kvset_int(e, "byte_start"),
                .length = c.dtob_kvset_uint(e, "length"),
                .ttl = c.dtob_kvset_int(e, "ttl"),
                .file = if (lf.len > 0) activity.LossyStr{ .s = lf } else null,
            }) catch return;
        }
    }
    jw.endArray() catch return;
    jw.endObject() catch return;
    out.writer.writeByte('\n') catch return;
    _ = io.writeAllFd(c.STDOUT_FILENO, out.written());
}

fn cmdStage(argc: c_int, argv: [*c][*c]u8) c_int {
    var args: RangeArgs = .{};
    if (!parseRangeArgs(argc, argv, "stage", &args)) return 2;
    const destination = arg_get(argc, argv, "--to");
    const deleting = arg_has(argc, argv, "--delete") != 0;
    if (deleting and destination != null) {
        writeErr("coact: --delete and --to are mutually exclusive\n");
        return 2;
    }
    var req = makeRangeRequest("stage", &args);
    if (deleting) req.number("delete", 1);
    if (destination != null) {
        var resolved: [4096]u8 = @splat(0);
        if (!resolveParentAndName(rt.cstrSlice(destination), &resolved, true)) {
            writeErr("coact: invalid rename destination or missing parent\n");
            req.deinit();
            return 2;
        }
        req.text("destination", std.mem.sliceTo(&resolved, 0));
    }
    var sock: [4096]u8 = @splat(0);
    if (c.daemon_spawn(&args.file, &sock, sock.len) != 0) {
        req.deinit();
        return 1;
    }
    const resp = daemonRequest(@ptrCast(&sock), req);
    if (!respOk(resp)) return finishResponse(resp);
    defer c.dtob_free(resp);

    var path_buf: [4096]u8 = undefined;
    const stage_path = respStr(resp, "stage", &path_buf);
    const expected_op: u64 = if (deleting) 1 else 2;
    if ((deleting or destination != null) and c.dtob_kvset_uint(resp, "operation") != expected_op) {
        var rel_req = makeRequest("release", std.mem.sliceTo(&args.file, 0), args.agent);
        rel_req.text("stage", stage_path);
        if (daemonRequest(@ptrCast(&sock), rel_req)) |ab| c.dtob_free(ab);
        writeErr("coact: running daemon lacks delete/rename support; retry after its active locks drain and it exits\n");
        return 1;
    }
    writeJsonLine(.{ .ok = true, .stage = activity.LossyStr{ .s = stage_path } });
    return 0;
}

fn cmdCommit(argc: c_int, argv: [*c][*c]u8) c_int {
    const author = arg_get(argc, argv, "--author");
    if (c.history_author_valid(author) == 0) {
        writeErr("coact: --author is required (1-32 bytes, no control characters)\n");
        return 2;
    }
    const file = arg_get(argc, argv, "--file");
    const agent = arg_get(argc, argv, "--agent");
    const stage = arg_get(argc, argv, "--stage");
    if (file == null or agent == null or stage == null) return 2;

    var resolved: [4096]u8 = @splat(0);
    var sock: [4096]u8 = @splat(0);
    _ = resolve_path(file, &resolved, resolved.len);
    c.ipc_socket_path(&resolved, &sock, sock.len);
    if (c.daemon_author_capable(&sock) <= 0) {
        writeErr("coact: running daemon lacks BLAKE3-256 NAB support; let locks drain and allow 30 seconds idle before retrying\n");
        return 1;
    }
    var req = makeRequest("commit", std.mem.sliceTo(&resolved, 0), rt.cstrSlice(agent));
    req.text("author", rt.cstrSlice(author));
    req.text("stage", rt.cstrSlice(stage));
    return finishResponse(daemonRequest(@ptrCast(&sock), req));
}

fn cmdRelease(argc: c_int, argv: [*c][*c]u8) c_int {
    const agent = arg_get(argc, argv, "--agent") orelse {
        writeErr("coact release: missing required --agent\n");
        return 2;
    };
    const file_arg = arg_get(argc, argv, "--file");
    const stage = arg_get(argc, argv, "--stage");
    if (stage != null and file_arg == null) {
        writeErr("coact release: --stage requires --file\n");
        return 2;
    }
    var resolved: [4096]u8 = @splat(0);
    var sock: [4096]u8 = @splat(0);
    if (file_arg != null) {
        _ = resolve_path(file_arg, &resolved, resolved.len);
        c.ipc_socket_path(&resolved, &sock, sock.len);
    } else {
        c.ipc_socket_path(null, &sock, sock.len);
    }
    var req = makeRequest("release", if (file_arg != null) std.mem.sliceTo(&resolved, 0) else null, rt.cstrSlice(agent));
    if (stage != null) req.text("stage", rt.cstrSlice(stage));
    return finishResponse(daemonRequest(@ptrCast(&sock), req));
}

fn cmdEvents(argc: c_int, argv: [*c][*c]u8) c_int {
    var sock: [4096]u8 = @splat(0);
    if (c.daemon_spawn("", &sock, sock.len) != 0) return 1;
    const reply = daemonRequest(@ptrCast(&sock), makeRequest("capabilities", null, null));
    const capable = reply != null and c.dtob_kvset_uint(reply, "activity") == 1;
    if (reply) |r| c.dtob_free(r);
    if (!capable) {
        writeErr("Running coact predates shared activity; restart it after active edits finish.\n");
        return 1;
    }
    if (arg_has(argc, argv, "--ensure") != 0) {
        writeJsonLine(.{ .socket = activity.LossyStr{ .s = std.mem.sliceTo(&sock, 0) } });
        return 0;
    }
    const fd = c.ipc_connect(&sock);
    if (fd < 0) return 1;
    defer _ = c.close(fd);
    const watch_req = "{\"cmd\":\"watch\",\"cursor\":{}}";
    if (c.ipc_send(fd, watch_req, watch_req.len) != 0) return 1;
    var buf: [8192]u8 = undefined;
    while (true) {
        const n = c.read(fd, &buf, buf.len);
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n < 0) return 1;
        if (n == 0) return 0;
        if (!io.writeAllFd(c.STDOUT_FILENO, buf[0..@intCast(n)])) return 0;
    }
}

fn cmdStatus(argc: c_int, argv: [*c][*c]u8) c_int {
    var file = arg_get(argc, argv, "--file");
    var resolved: [4096]u8 = @splat(0);
    if (file != null) file = resolve_path(file, &resolved, resolved.len);
    var sock: [4096]u8 = @splat(0);
    c.ipc_socket_path(file, &sock, sock.len);
    const resp = daemonRequest(@ptrCast(&sock), makeRequest("status", if (file != null) rt.cstrSlice(file) else null, null)) orelse {
        writeErr("no active locks\n");
        return 0;
    };
    defer c.dtob_free(resp);
    printStatusJson(resp);
    return 0;
}

fn cmdMkdirLocal(argc: c_int, argv: [*c][*c]u8) c_int {
    const path = arg_get(argc, argv, "--path");
    const author = arg_get(argc, argv, "--author");
    if (path == null or c.history_author_valid(author) == 0) {
        writeErr("coact mkdir: --path and --author are required\n");
        return 2;
    }
    var resolved: [4096]u8 = @splat(0);
    var sock: [4096]u8 = @splat(0);
    _ = resolve_path(path, &resolved, resolved.len);
    if (c.daemon_spawn(&resolved, &sock, sock.len) != 0) return 1;
    var req = makeRequest("mkdir", std.mem.sliceTo(&resolved, 0), null);
    req.text("author", rt.cstrSlice(author));
    return finishResponse(daemonRequest(@ptrCast(&sock), req));
}

fn cmdWatch(argc: c_int, argv: [*c][*c]u8) c_int {
    return watch.cliWatch(argc, argv);
}

pub fn cliMain(argc: c_int, argv: [*c][*c]u8) callconv(.c) c_int {
    if (argc < 2) {
        usage();
        return 2;
    }
    const cmd = rt.cstrSlice(argv[1]);
    // run a program as an agent under the harness (src/run.zig)
    if (std.mem.eql(u8, cmd, "-p") or std.mem.eql(u8, cmd, "--prefix"))
        return run.cliPrefix(argc, argv);
    if (std.mem.eql(u8, cmd, "sesh"))
        return sesh.cliSesh(argc, argv);
    if (std.mem.eql(u8, cmd, "login"))
        return sesh.cliLogin(argc, argv);
    if (std.mem.eql(u8, cmd, "connect"))
        return sesh.cliConnect(argc, argv);
    if (std.mem.eql(u8, cmd, "billing"))
        return sesh.cliBilling(argc, argv);
    if (std.mem.eql(u8, cmd, "watch"))
        return cmdWatch(argc, argv);
    if (std.mem.eql(u8, cmd, "history")) {
        const file = arg_get(argc, argv, "--file") orelse {
            writeErr("usage: coact history --file PATH [--retry]\n");
            return 2;
        };
        var resolved: [4096]u8 = @splat(0);
        if (resolve_path(file, &resolved, resolved.len) == null) return 2;
        return c.history_command(&resolved, arg_has(argc, argv, "--retry"));
    }

    const has_socket = arg_get(argc, argv, "--socket") != null;
    if (std.mem.eql(u8, cmd, "serve") or std.mem.eql(u8, cmd, "conclude"))
        return c.account_cli(argc, argv);
    if (has_socket and (std.mem.eql(u8, cmd, "stage") or std.mem.eql(u8, cmd, "commit") or
        std.mem.eql(u8, cmd, "release") or std.mem.eql(u8, cmd, "mkdir")))
        return c.account_cli(argc, argv);
    // byte-range locks only exist through a bridge socket (--socket or $ALOCK_SOCKET)
    if (std.mem.eql(u8, cmd, "lock") or std.mem.eql(u8, cmd, "renew") or std.mem.eql(u8, cmd, "unlock") or
        std.mem.eql(u8, cmd, "mount") or std.mem.eql(u8, cmd, "unmount"))
        return c.account_cli(argc, argv);

    if (std.mem.eql(u8, cmd, "mkdir")) return cmdMkdirLocal(argc, argv);
    if (std.mem.eql(u8, cmd, "stage")) return cmdStage(argc, argv);
    if (std.mem.eql(u8, cmd, "commit")) return cmdCommit(argc, argv);
    if (std.mem.eql(u8, cmd, "release")) return cmdRelease(argc, argv);
    if (std.mem.eql(u8, cmd, "status")) return cmdStatus(argc, argv);
    if (std.mem.eql(u8, cmd, "events")) return cmdEvents(argc, argv);

    usage();
    return 2;
}

export fn alock_cli_main(argc: c_int, argv: [*c][*c]u8) c_int {
    return cliMain(argc, argv);
}
