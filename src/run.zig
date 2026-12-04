//! `coact -p`: run a program as an agent under the harness.
//!
//!   coact -p [--] command [args...]
//!
//! The agent never touches the real directory: it runs under a sandbox (Seatbelt,
//! through sandbox-exec) that denies writes there, so the mount below is its
//! only way in. If the sandbox cannot be applied, the command does not run. For
//! the life of the command coact:
//!   1. starts a bridge for it (in a forked process of its own, in this user's
//!      account: the agent is this user, so the peer check admits our own uid);
//!   2. opens the agent's view of the root and mounts it (nfs.zig);
//!   3. runs the command with the mount as its working directory and
//!      $ALOCK_SOCKET pointing at its bridge (locking is implicit, but
//!      `coact lock` / `renew` / `unlock` still work inside it); claude, codex
//!      and agy also get a line in their system prompt saying why a write can
//!      fail (agent_prompt);
//!   4. when the command exits, however it exits, unmounts the view and lets the
//!      bridge go, which releases the agent's locks.
//!
//! The bridge learns that we are gone from its control pipe: if this process is
//! killed outright the pipe closes, the bridge stops, releases the locks, and
//! unmounts the view on its way out.
//!
//! The command keeps the terminal (it stays in this foreground process group),
//! so full-screen agents behave as they do without coact. SIGINT and SIGQUIT
//! are the agent's to handle; SIGTERM and SIGHUP are forwarded to it.
const std = @import("std");
const builtin = @import("builtin");
const rt = @import("c.zig");
const c = rt.c;
const account = @import("account.zig");
const config = @import("config.zig");
const sesh = @import("sesh.zig");
const transport = @import("transport.zig");

const Err = account.Err;
const Fail = account.Fail;

const SignalHandler = ?*const align(1) fn (c_int) callconv(.c) void;
extern "c" fn signal(sig: c_int, handler: SignalHandler) callconv(.c) SignalHandler;
const sig_dfl: SignalHandler = null;
const sig_ign: SignalHandler = @ptrFromInt(1);

extern "c" fn _NSGetExecutablePath(buf: [*]u8, bufsize: *u32) c_int;

/// Absolute path of this very binary, so the agent (or `coact watch`) can find
/// it and its sibling binaries even when PATH is rewritten.
pub fn selfPath(out: *[4096:0]u8, fallback: []const u8) []const u8 {
    if (builtin.os.tag == .macos) {
        var raw: [4096:0]u8 = @splat(0);
        var size: u32 = raw.len;
        if (_NSGetExecutablePath(&raw, &size) == 0 and c.realpath(&raw, out) != null)
            return std.mem.sliceTo(out, 0);
    } else {
        if (c.realpath("/proc/self/exe", out) != null)
            return std.mem.sliceTo(out, 0);
    }
    rt.copyStrZ(out, fallback);
    return std.mem.sliceTo(out, 0);
}

const sandbox_exec = "/usr/bin/sandbox-exec";
const wall_profile_base =
    "(version 1)" ++
    "(allow default)" ++
    "(deny file-write* (subpath (param \"ROOT\")))" ++
    "(deny network-outbound (remote unix-socket (subpath (param \"DAEMON_DIR\"))))" ++
    "(deny file-write* (subpath (param \"DAEMON_DIR\")))" ++
    "(deny file-write* (literal (param \"SOCK\")))" ++
    "(deny file-write* (subpath (param \"RULES\")))" ++
    "(deny file-write-unlink (literal (param \"BASE\")))" ++
    "(deny network-outbound (remote unix-socket (regex #\"/alock-p-[^/]+/b\\.sock$\")))" ++
    "(allow network-outbound (remote unix-socket (literal (param \"SOCK\"))))";

fn canonicalOrFallback(path: [:0]const u8, out: *[4096:0]u8) []const u8 {
    if (c.realpath(path.ptr, out) != null) return std.mem.sliceTo(out, 0);
    if (std.fs.path.dirname(path)) |parent| {
        if (parent.len > 0 and parent.len < 4096) {
            var pbuf: [4096:0]u8 = @splat(0);
            rt.copyStrZ(&pbuf, parent);
            var rbuf: [4096:0]u8 = @splat(0);
            if (c.realpath(&pbuf, &rbuf) != null) {
                const rp = std.mem.sliceTo(&rbuf, 0);
                const leaf = std.fs.path.basename(path);
                if (rt.bufPrintZ(out, "{s}/{s}", .{ rp, leaf })) |joined| return joined else |_| {}
            }
        }
    }
    rt.copyStrZ(out, path);
    return std.mem.sliceTo(out, 0);
}

/// What an agent is told, once, in its system prompt: it edits as it would
/// anywhere (locking is implicit), and this is why a write can fail.
const agent_prompt =
    "Files in this directory are shared with other agents working at the same time. " ++
    "Edit them normally. If a write fails with \"Permission denied\", another agent is " ++
    "editing that part of the file: re-read the file and try again in a moment, or work " ++
    "on something else first.";

/// The agents alock knows how to hand that prompt to, by command name:
///   claude  --append-system-prompt <text>
///   codex   -c developer_instructions="<text>" --sandbox danger-full-access
///           (macOS forbids nesting Seatbelt inside alock's own sandbox-exec)
///   agy     --add-dir <dir>, with the text as <dir>/AGENTS.md: it has no
///           prompt flag but reads the rules file of every workspace directory
/// Anything else runs as given.
const Agent = enum { claude, codex, agy, other };

fn agentKind(command: []const u8) Agent {
    const name = std.fs.path.basename(command);
    inline for (.{ .claude, .codex, .agy }) |kind| {
        if (std.mem.eql(u8, name, @tagName(kind))) return kind;
    }
    return .other;
}

fn tomlString(comptime s: []const u8) []const u8 {
    comptime var out: []const u8 = "\"";
    inline for (s) |ch| {
        out = out ++ switch (ch) {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            else => &[_]u8{ch},
        };
    }
    return out ++ "\"";
}

fn hasCodexSandboxFlag(cmd_args: []const []const u8) bool {
    for (cmd_args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--")) break;
        if (std.mem.eql(u8, arg, "-s") or std.mem.eql(u8, arg, "--sandbox") or
            std.mem.startsWith(u8, arg, "--sandbox=") or
            std.mem.eql(u8, arg, "--dangerously-bypass-approvals-and-sandbox"))
            return true;
    }
    return false;
}

fn shouldInjectPrompt(cmd_args: []const []const u8) bool {
    if (cmd_args.len <= 1) return true;
    const sub = cmd_args[1];
    const skip_subs = [_][]const u8{
        "mcp",      "login",        "logout",      "config",            "update",
        "doctor",   "install",      "uninstall",   "auth",              "completion",
        "completions", "features",  "sandbox",     "cloud",             "app",
        "execpolicy", "debug",      "fork",        "resume",            "setup-token",
        "migrate-installer", "plugin", "plugins",  "agents",            "help",
        "version",
    };
    for (skip_subs) |s| {
        if (std.mem.eql(u8, sub, s)) return false;
    }
    for (cmd_args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--")) break;
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help") or
            std.mem.eql(u8, arg, "-V") or std.mem.eql(u8, arg, "--version"))
            return false;
    }
    return true;
}

const codex_instructions = "developer_instructions=" ++ tomlString(agent_prompt);

/// Write agy's rules file into the scratch directory.
fn writeRules(dir: [:0]const u8, file: [:0]const u8) bool {
    if (c.mkdir(dir.ptr, 0o700) != 0) return false;
    const fd = c.open(file.ptr, c.O_WRONLY | c.O_CREAT | c.O_EXCL, @as(c_uint, 0o600));
    if (fd < 0) return false;
    defer _ = c.close(fd);
    const text = agent_prompt ++ "\n";
    return c.write(fd, text.ptr, text.len) == text.len;
}

/// Remove everything in the scratch directory, and the directory.
fn removeScratch(rules_file: [:0]const u8, rules_dir: [:0]const u8, mount_z: [:0]const u8, base: [*:0]const u8) void {
    _ = c.unlink(rules_file.ptr);
    _ = c.rmdir(rules_dir.ptr);
    _ = c.rmdir(mount_z.ptr);
    _ = c.rmdir(base);
}

pub fn isExecFile(path: [*:0]const u8) bool {
    var st: c.struct_stat = undefined;
    return c.stat(path, &st) == 0 and (@as(u32, st.st_mode) & 0o170000) == 0o100000 and c.access(path, c.X_OK) == 0;
}

/// Resolve `command` the way execvp would, writing the NUL-terminated path into `out`.
pub fn findCommand(command: []const u8, out: *[4096:0]u8) ?[:0]const u8 {
    if (std.mem.indexOfScalar(u8, command, '/') != null) {
        const z = rt.bufPrintZ(out, "{s}", .{command}) catch return null;
        return if (isExecFile(z.ptr)) z else null;
    }
    const path_env = rt.cstrSlice(c.getenv("PATH"));
    if (path_env.len == 0) return null;
    var dirs = std.mem.splitScalar(u8, path_env, ':');
    while (dirs.next()) |raw_dir| {
        const dir = if (raw_dir.len > 0) raw_dir else ".";
        const z = rt.bufPrintZ(out, "{s}/{s}", .{ dir, command }) catch continue;
        if (isExecFile(z.ptr)) return z;
    }
    return null;
}

/// Is `command` runnable the way execvp would find it? (Checked up front so a
/// typo is 127 and not the sandbox tool's status.)
fn commandFound(command: []const u8) bool {
    var buf: [4096:0]u8 = undefined;
    return findCommand(command, &buf) != null;
}

var agent_pid: c.pid_t = 0;

fn forwardSignal(sig: c_int) callconv(.c) void {
    if (agent_pid > 0) _ = c.kill(agent_pid, sig);
}

/// Where the command starts: args[0] is alock and args[1] is -p; a `--` after
/// them is allowed and skipped, for a command whose name begins with a dash.
fn commandStart(args: []const []const u8, err: *Err) Fail!usize {
    var i: usize = 2;
    if (i < args.len and std.mem.eql(u8, args[i], "--")) i += 1;
    if (i >= args.len) return err.set(400, "Missing command: coact -p [--] command [args...]");
    return i;
}

fn waitReady(fd: c_int) bool {
    var pfd = c.struct_pollfd{ .fd = fd, .events = c.POLLIN, .revents = 0 };
    var buf: [256]u8 = undefined;
    var have: usize = 0;
    while (true) {
        if (c.poll(&pfd, 1, 20000) <= 0) return false;
        const n = c.read(fd, &buf[have], buf.len - have);
        if (n <= 0) return false;
        have += @intCast(n);
        if (std.mem.indexOfScalar(u8, buf[0..have], '\n') != null)
            return std.mem.indexOf(u8, buf[0..have], "\"ready\":true") != null;
        if (have == buf.len) return false;
    }
}

fn stderrMsg(msg: []const u8) void {
    _ = c.write(c.STDERR_FILENO, "coact: ", 7);
    _ = c.write(c.STDERR_FILENO, msg.ptr, msg.len);
    _ = c.write(c.STDERR_FILENO, "\n", 1);
}

/// Stop the bridge: closing its control pipe makes it conclude, release the
/// agent's locks, close the view and exit.
fn stopBridge(control_write: c_int, bridge: c.pid_t) void {
    _ = c.close(control_write);
    var status: c_int = 0;
    while (c.waitpid(bridge, &status, 0) < 0 and rt.errnoVal() == c.EINTR) {}
}

fn exitCode(status: c_int) c_int {
    if ((status & 0x7f) == 0) return (status >> 8) & 0xff;
    return 128 + (status & 0x7f);
}

pub fn runPrefix(args: []const []const u8, err: *Err) Fail!c_int {
    if (builtin.os.tag != .macos) return err.set(400, "coact -p needs macOS: the agent's view is mounted with mount_nfs");
    const command_start = try commandStart(args, err);
    // no wall, no run: an agent that could write the real directory directly
    // would make every lock advisory
    if (c.access(sandbox_exec, c.X_OK) != 0)
        return err.set(500, "coact -p needs /usr/bin/sandbox-exec to fence off the real directory");
    const a = rt.allocator;

    // the directory the agent gets a view of: if inside a linked sesh, strictly
    // scope the view to that sesh root and route through the remote-backed NFS view;
    // otherwise use the local daemon for the current directory.
    var cwd_buf: [4096]u8 = undefined;
    if (c.getcwd(&cwd_buf, cwd_buf.len) == null) return err.set(500, "Cannot read the working directory");
    const cwd_raw = std.mem.sliceTo(&cwd_buf, 0);
    const cwd_canon = try transport.canonicalRoot(cwd_raw, err);
    defer a.free(cwd_canon);

    var active_sesh = sesh.findEnclosingSesh(cwd_canon);
    defer if (active_sesh) |*s| s.deinit();

    var remote_auth_hdr: ?[]u8 = null;
    defer if (remote_auth_hdr) |h| a.free(h);
    const root: []const u8 = if (active_sesh) |s| blk: {
        const tok = try sesh.resolveTokenForServer(s.server, err);
        defer a.free(tok);
        remote_auth_hdr = std.fmt.allocPrint(a, "Bearer {s}", .{tok}) catch return err.oom();
        var note_buf: [512]u8 = undefined;
        if (std.fmt.bufPrint(&note_buf, "sesh {s} ({s}) — remote-backed NFS view active", .{ s.sesh_id, s.dir })) |msg| {
            stderrMsg(msg);
        } else |_| {}
        break :blk s.dir;
    } else cwd_canon;
    const remote_url: ?[]const u8 = if (active_sesh) |s| s.remote_url else null;
    const auth_slice: []const u8 = remote_auth_hdr orelse "";

    // a private scratch directory: the bridge socket and the mount
    var base_buf: [256:0]u8 = @splat(0);
    const tmp = rt.cstrSlice(c.getenv("TMPDIR"));
    const tmp_dir = std.mem.trimEnd(u8, if (tmp.len > 0) tmp else "/tmp", "/");
    _ = rt.bufPrintZ(&base_buf, "{s}/alock-p-XXXXXX", .{tmp_dir}) catch return err.set(500, "TMPDIR is too long");
    if (c.mkdtemp(&base_buf) == null) return err.set(500, "Cannot create a scratch directory");
    // canonical: the bridge refuses a socket whose path goes through a symlink
    // (/var is one on macOS)
    var real_buf: [4096:0]u8 = @splat(0);
    if (c.realpath(&base_buf, &real_buf) == null) {
        _ = c.rmdir(&base_buf);
        return err.set(500, "Cannot resolve the scratch directory");
    }
    const base = std.mem.sliceTo(&real_buf, 0);

    const sock_path = std.fmt.allocPrint(a, "{s}/b.sock", .{base}) catch return err.oom();
    defer a.free(sock_path);
    const leaf = std.fs.path.basename(root);
    const mount_dir = std.fmt.allocPrint(a, "{s}/{s}", .{ base, if (leaf.len > 0) leaf else "root" }) catch return err.oom();
    defer a.free(mount_dir);
    const mount_z = try account.dupZ(mount_dir, err);
    defer a.free(mount_z);
    if (c.mkdir(mount_z.ptr, 0o700) != 0 and rt.errnoVal() != c.EEXIST) {
        _ = c.rmdir(base.ptr);
        return err.set(500, "Cannot create the mount point");
    }
    const rules_dir = std.fmt.allocPrintSentinel(a, "{s}/agent", .{base}, 0) catch return err.oom();
    defer a.free(rules_dir);
    const rules_file = std.fmt.allocPrintSentinel(a, "{s}/AGENTS.md", .{rules_dir}, 0) catch return err.oom();
    defer a.free(rules_file);

    // 1. the bridge, in a process of its own
    var control: [2]c_int = undefined;
    var ready: [2]c_int = undefined;
    if (c.pipe(&control) != 0) {
        removeScratch(rules_file, rules_dir, mount_z, base.ptr);
        return err.set(500, "Cannot create pipes");
    }
    if (c.pipe(&ready) != 0) {
        _ = c.close(control[0]);
        _ = c.close(control[1]);
        removeScratch(rules_file, rules_dir, mount_z, base.ptr);
        return err.set(500, "Cannot create pipes");
    }
    const bridge = c.fork();
    if (bridge < 0) {
        _ = c.close(control[0]);
        _ = c.close(control[1]);
        _ = c.close(ready[0]);
        _ = c.close(ready[1]);
        removeScratch(rules_file, rules_dir, mount_z, base.ptr);
        return err.set(500, "Cannot fork the bridge");
    }
    if (bridge == 0) {
        _ = c.setpgid(0, 0); // a terminal's Ctrl-C belongs to the agent, not to us
        _ = c.dup2(control[0], c.STDIN_FILENO);
        _ = c.dup2(ready[1], c.STDOUT_FILENO);
        _ = c.close(control[0]);
        _ = c.close(control[1]);
        _ = c.close(ready[0]);
        _ = c.close(ready[1]);
        var e: Err = .{};
        transport.serveLoop(root, sock_path, c.getuid(), remote_url, auth_slice, true, &e) catch {
            if (e.message.len > 0) stderrMsg(e.message);
            c._exit(1);
        };
        // The supervisor is done or gone. In the normal case it has already
        // unmounted; if it was killed, do not leave a dead mount behind.
        var u: Err = .{};
        transport.unmountView(sock_path, mount_z, true, &u) catch u.deinit();
        removeScratch(rules_file, rules_dir, mount_z, base.ptr);
        c._exit(0);
    }
    _ = c.close(control[0]);
    _ = c.close(ready[1]);
    const ready_ok = waitReady(ready[0]);
    _ = c.close(ready[0]);
    if (!ready_ok) {
        stopBridge(control[1], bridge);
        removeScratch(rules_file, rules_dir, mount_z, base.ptr);
        return err.set(500, "The bridge did not start");
    }

    // 2. the view
    _ = transport.mountView(sock_path, mount_z, err) catch |e| {
        stopBridge(control[1], bridge);
        removeScratch(rules_file, rules_dir, mount_z, base.ptr);
        return e;
    };

    // 3. the agent: its working directory is the same place inside the view
    const inside = if (std.mem.startsWith(u8, cwd_canon, root) and (cwd_canon.len == root.len or cwd_canon[root.len] == '/' or std.mem.eql(u8, root, "/")))
        cwd_canon[root.len..]
    else
        "";
    const agent_cwd = std.fmt.allocPrintSentinel(a, "{s}{s}", .{ mount_dir, inside }, 0) catch return err.oom();
    defer a.free(agent_cwd);
    const sock_z = try account.dupZ(sock_path, err);
    defer a.free(sock_z);
    var self_buf: [4096:0]u8 = @splat(0);
    _ = selfPath(&self_buf, args[0]);
    // The wall: the command runs under a macOS sandbox that denies writes to
    // the real directory, renames of its ancestors, direct connections to the
    // unsandboxed daemon socket or peer bridges, and tampering with the scratch
    // dir. Every path goes through -D (no profile quoting) and is canonical.
    var daemon_buf: [4096:0]u8 = @splat(0);
    const daemon_dir = canonicalOrFallback(config.alock_sock_dir, &daemon_buf);
    var kept: std.ArrayList([:0]u8) = .empty;
    defer {
        for (kept.items) |s| a.free(s);
        kept.deinit(a);
    }
    var profile: std.ArrayList(u8) = .empty;
    defer profile.deinit(a);
    profile.appendSlice(a, wall_profile_base) catch return err.oom();

    var argv: std.ArrayList(?[*:0]const u8) = .empty;
    defer argv.deinit(a);
    argv.append(a, sandbox_exec) catch return err.oom();

    const base_params = [_]struct { k: []const u8, v: []const u8 }{
        .{ .k = "ROOT", .v = root },
        .{ .k = "DAEMON_DIR", .v = daemon_dir },
        .{ .k = "SOCK", .v = sock_path },
        .{ .k = "RULES", .v = rules_dir },
        .{ .k = "BASE", .v = base },
    };
    for (base_params) |kv| {
        const p = std.fmt.allocPrintSentinel(a, "{s}={s}", .{ kv.k, kv.v }, 0) catch return err.oom();
        kept.append(a, p) catch return err.oom();
        argv.append(a, "-D") catch return err.oom();
        argv.append(a, p.ptr) catch return err.oom();
    }
    var anc_i: usize = 0;
    var scan: usize = 1;
    while (scan < root.len) {
        const slash = std.mem.indexOfScalarPos(u8, root, scan, '/') orelse break;
        const anc = root[0..slash];
        const p = std.fmt.allocPrintSentinel(a, "ANC{d}={s}", .{ anc_i, anc }, 0) catch return err.oom();
        kept.append(a, p) catch return err.oom();
        argv.append(a, "-D") catch return err.oom();
        argv.append(a, p.ptr) catch return err.oom();
        const rule = std.fmt.allocPrint(a, "(deny file-write-unlink (literal (param \"ANC{d}\")))", .{anc_i}) catch return err.oom();
        defer a.free(rule);
        profile.appendSlice(a, rule) catch return err.oom();
        anc_i += 1;
        scan = slash + 1;
    }

    // No-bleed sesh isolation: deny reading/writing Coact credentials, sesh link metadata,
    // and every OTHER linked sesh directory on disk so an agent can never bleed across seshes.
    if (active_sesh != null) {
        var cfg_raw_buf: [4096]u8 = undefined;
        if (sesh.configDirPath(&cfg_raw_buf)) |cfg_raw| {
            const cfg_z = try account.dupZ(cfg_raw, err);
            defer a.free(cfg_z);
            var cfg_c_buf: [4096:0]u8 = @splat(0);
            const cfg_canon = canonicalOrFallback(cfg_z, &cfg_c_buf);
            const p = std.fmt.allocPrintSentinel(a, "COACT_CFG={s}", .{cfg_canon}, 0) catch return err.oom();
            kept.append(a, p) catch return err.oom();
            argv.append(a, "-D") catch return err.oom();
            argv.append(a, p.ptr) catch return err.oom();
            profile.appendSlice(a, "(deny file-read* file-write* (subpath (param \"COACT_CFG\")))") catch return err.oom();
        }
        var links_raw_buf: [4096]u8 = undefined;
        if (sesh.seshLinksDirPath(&links_raw_buf)) |links_raw| {
            const links_z = try account.dupZ(links_raw, err);
            defer a.free(links_z);
            var links_c_buf: [4096:0]u8 = @splat(0);
            const links_canon = canonicalOrFallback(links_z, &links_c_buf);
            const p = std.fmt.allocPrintSentinel(a, "COACT_LINKS={s}", .{links_canon}, 0) catch return err.oom();
            kept.append(a, p) catch return err.oom();
            argv.append(a, "-D") catch return err.oom();
            argv.append(a, p.ptr) catch return err.oom();
            profile.appendSlice(a, "(deny file-read* file-write* (subpath (param \"COACT_LINKS\")))") catch return err.oom();
        }
        const other_seshes = sesh.listOtherSeshDirs(root);
        defer {
            for (other_seshes) |od| a.free(od);
            a.free(other_seshes);
        }
        for (other_seshes, 0..) |od, oi| {
            const od_z = try account.dupZ(od, err);
            defer a.free(od_z);
            var od_c_buf: [4096:0]u8 = @splat(0);
            const od_canon = canonicalOrFallback(od_z, &od_c_buf);
            const p = std.fmt.allocPrintSentinel(a, "OTHER_SESH_{d}={s}", .{ oi, od_canon }, 0) catch return err.oom();
            kept.append(a, p) catch return err.oom();
            argv.append(a, "-D") catch return err.oom();
            argv.append(a, p.ptr) catch return err.oom();
            const rule = std.fmt.allocPrint(a, "(deny file-read* file-write* (subpath (param \"OTHER_SESH_{d}\")))", .{oi}) catch return err.oom();
            defer a.free(rule);
            profile.appendSlice(a, rule) catch return err.oom();
        }
    }

    const profile_z = try account.dupZ(profile.items, err);
    kept.append(a, profile_z) catch return err.oom();
    argv.append(a, "-p") catch return err.oom();
    argv.append(a, profile_z.ptr) catch return err.oom();

    // the system prompt goes in right after the command name, unless this is a
    // help/version/subcommand invocation that would reject prompt flags
    const prompt_args: []const ?[*:0]const u8 = if (shouldInjectPrompt(args[command_start..])) switch (agentKind(args[command_start])) {
        .claude => &.{ "--append-system-prompt", agent_prompt },
        .codex => if (hasCodexSandboxFlag(args[command_start..]))
            &.{ "-c", codex_instructions }
        else
            &.{ "-c", codex_instructions, "--sandbox", "danger-full-access" },
        .agy => if (writeRules(rules_dir, rules_file)) &.{ "--add-dir", rules_dir.ptr } else blk: {
            stderrMsg("could not write the agent's rules file; running without it");
            break :blk &.{};
        },
        .other => &.{},
    } else &.{};

    const cmd_idx = argv.items.len;
    for (args[command_start..], 0..) |arg, n| {
        const z = try account.dupZ(arg, err);
        kept.append(a, z) catch return err.oom();
        argv.append(a, z.ptr) catch return err.oom();
        if (n == 0) {
            for (prompt_args) |p| argv.append(a, p) catch return err.oom();
        }
    }
    argv.append(a, null) catch return err.oom();
    const command_z = argv.items[cmd_idx].?;

    const agent = c.fork();
    if (agent < 0) {
        transport.unmountView(sock_path, mount_z, true, err) catch {};
        stopBridge(control[1], bridge);
        removeScratch(rules_file, rules_dir, mount_z, base.ptr);
        return err.set(500, "Cannot fork the agent");
    }
    if (agent == 0) {
        _ = c.close(control[1]); // the agent must not keep the bridge alive
        _ = signal(c.SIGINT, sig_dfl);
        _ = signal(c.SIGQUIT, sig_dfl);
        _ = signal(c.SIGTERM, sig_dfl);
        _ = signal(c.SIGHUP, sig_dfl);
        if (c.chdir(agent_cwd.ptr) != 0) {
            stderrMsg("cannot enter the view");
            c._exit(126);
        }
        _ = c.setenv("ALOCK_SOCKET", sock_z.ptr, 1);
        _ = c.setenv("ALOCK_BIN", &self_buf, 1);
        _ = c.setenv("COACT_BIN", &self_buf, 1);
        if (active_sesh) |s| {
            var sid_z: [16:0]u8 = @splat(0);
            rt.copyStrZ(&sid_z, s.sesh_id);
            _ = c.setenv("COACT_SESH_ID", &sid_z, 1);
        }
        // a missing command is 127 as in a shell, not the sandbox tool's own status
        if (!commandFound(std.mem.span(command_z))) {
            stderrMsg("cannot run the command");
            c._exit(127);
        }
        _ = c.execv(sandbox_exec, @ptrCast(@constCast(argv.items.ptr)));
        stderrMsg("cannot run the sandbox");
        c._exit(126);
    }

    // 4. supervise: the agent owns the terminal and its own Ctrl-C
    agent_pid = agent;
    _ = signal(c.SIGINT, sig_ign);
    _ = signal(c.SIGQUIT, sig_ign);
    _ = signal(c.SIGTERM, forwardSignal);
    _ = signal(c.SIGHUP, forwardSignal);
    var status: c_int = 0;
    while (true) {
        const r = c.waitpid(agent, &status, 0);
        if (r == agent) break;
        if (r < 0 and rt.errnoVal() == c.EINTR) continue;
        status = 0;
        break;
    }
    agent_pid = 0;

    var cleanup_err: Err = .{};
    transport.unmountView(sock_path, mount_z, true, &cleanup_err) catch {
        stderrMsg("could not unmount the view; run: umount -f <mount>");
        cleanup_err.deinit();
    };
    stopBridge(control[1], bridge);
    removeScratch(rules_file, rules_dir, mount_z, base.ptr);
    return exitCode(status);
}

/// C-ABI entry: `coact -p ...`.
pub fn cliPrefix(argc: c_int, argv: [*c][*c]u8) c_int {
    const count: usize = if (argc > 0) @intCast(argc) else 0;
    const args = rt.allocator.alloc([]const u8, count) catch return 1;
    defer rt.allocator.free(args);
    for (0..count) |i| args[i] = rt.cstrSlice(argv[i]);
    var err: Err = .{};
    if (runPrefix(args, &err)) |code| {
        return code;
    } else |_| {
        defer err.deinit();
        if (err.message.len > 0) stderrMsg(err.message);
        return 1;
    }
}
