//! `coact sesh new`, `coact sesh join`, `coact sesh sync`, and `coact billing`.
//!
//! Talks to a `coact-server` control plane over HTTPS/HTTP (filesystem-only
//! sessions at `/sesh/<ID>` where `<ID>` matches `[0-9A-F]{8}`, plus prepaid
//! Base USDC deposit addresses via `/billing/deposit-address`).
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const account = @import("account.zig");
const activity = @import("activity.zig");
const io = @import("account_io.zig");
const run = @import("run.zig");
const transport = @import("transport.zig");

const Err = account.Err;
const Fail = account.Fail;

const SignalHandler = ?*const align(1) fn (c_int) callconv(.c) void;
extern "c" fn signal(sig: c_int, handler: SignalHandler) callconv(.c) SignalHandler;
const sig_dfl: SignalHandler = null;
const sig_ign: SignalHandler = @ptrFromInt(1);

var child_pid: c.pid_t = 0;
var interrupted: std.atomic.Value(bool) = .init(false);

fn handleStopSignal(sig: c_int) callconv(.c) void {
    interrupted.store(true, .release);
    const pid = child_pid;
    if (pid > 0) _ = c.kill(pid, sig);
}

fn writeErr(msg: []const u8) void {
    _ = io.writeAllFd(c.STDERR_FILENO, msg);
}

fn stderrLine(msg: []const u8) void {
    writeErr("coact: ");
    writeErr(msg);
    writeErr("\n");
}

fn stdoutLine(msg: []const u8) void {
    _ = io.writeAllFd(c.STDOUT_FILENO, msg);
    _ = io.writeAllFd(c.STDOUT_FILENO, "\n");
}

fn stdoutJson(val: anytype, err: *Err) Fail!void {
    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer out.deinit();
    std.json.Stringify.value(val, .{ .emit_null_optional_fields = false }, &out.writer) catch return err.oom();
    stdoutLine(out.written());
}

fn envSlice(name: [*:0]const u8) ?[]const u8 {
    const p = c.getenv(name);
    if (p == null) return null;
    const s = std.mem.span(p);
    return if (s.len > 0) s else null;
}

fn isValidSeshId(id: []const u8) bool {
    if (id.len != 8) return false;
    for (id) |ch| {
        const ok = (ch >= '0' and ch <= '9') or (ch >= 'A' and ch <= 'F');
        if (!ok) return false;
    }
    return true;
}

fn mkdirAll(path: []const u8, mode: c.mode_t) bool {
    if (path.len == 0) return false;
    var buf: [4096]u8 = @splat(0);
    if (path.len >= buf.len) return false;
    @memcpy(buf[0..path.len], path);
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or buf[i] == '/') {
            const saved = buf[i];
            buf[i] = 0;
            if (c.mkdir(@ptrCast(&buf), mode) != 0) {
                const e = rt.errnoVal();
                if (e != c.EEXIST) return false;
            }
            buf[i] = saved;
        }
    }
    return true;
}

fn readFileAlloc(path: []const u8, max_bytes: usize) ?[]u8 {
    var path_z: [4096:0]u8 = @splat(0);
    if (path.len >= path_z.len) return null;
    @memcpy(path_z[0..path.len], path);
    const fd = c.open(&path_z, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) return null;
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or (st.st_mode & c.S_IFMT) != c.S_IFREG or st.st_size < 0) return null;
    const sz: usize = @intCast(st.st_size);
    if (sz > max_bytes) return null;
    const out = rt.allocator.alloc(u8, sz) catch return null;
    if (sz > 0 and !io.readExactFd(fd, out)) {
        rt.allocator.free(out);
        return null;
    }
    return out;
}

fn writeFileMode(path: []const u8, data: []const u8, mode: c.mode_t) bool {
    if (std.fs.path.dirname(path)) |parent| {
        if (parent.len > 0 and !mkdirAll(parent, 0o755)) return false;
    }
    var path_z: [4096:0]u8 = @splat(0);
    if (path.len >= path_z.len) return false;
    @memcpy(path_z[0..path.len], path);
    // If file is currently write-capped (a-w during an active sesh), briefly restore u+w so coact can update it.
    var st: c.struct_stat = undefined;
    if (c.lstat(&path_z, &st) == 0 and (st.st_mode & c.S_IFMT) == c.S_IFREG and (st.st_mode & 0o200) == 0) {
        _ = c.chmod(&path_z, (st.st_mode & 0o777) | 0o200);
    }
    const fd = c.open(&path_z, c.O_WRONLY | c.O_CREAT | c.O_TRUNC | c.O_NOFOLLOW, @as(c_uint, mode | 0o200));
    if (fd < 0) return false;
    defer _ = c.close(fd);
    if (data.len > 0 and !io.writeAllFd(fd, data)) return false;
    _ = c.fchmod(fd, mode);
    return true;
}

/// Write-cap (a-w) or restore (u+w) regular files in a local sesh working tree (skipping `.git` and symlinks).
/// Used only for seshes so external non-coact editors cannot introduce local drift while attached.
fn setTreeWritable(abs_dir: []const u8, writable: bool) void {
    var dir_z: [4096:0]u8 = @splat(0);
    if (abs_dir.len >= dir_z.len) return;
    @memcpy(dir_z[0..abs_dir.len], abs_dir);
    const dir = c.opendir(&dir_z) orelse return;
    defer _ = c.closedir(dir);

    while (c.readdir(dir)) |entry| {
        const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or std.mem.eql(u8, name, ".git")) continue;
        const child = std.fmt.allocPrint(rt.allocator, "{s}/{s}", .{ abs_dir, name }) catch continue;
        defer rt.allocator.free(child);
        var cz: [4096:0]u8 = @splat(0);
        if (child.len >= cz.len) continue;
        @memcpy(cz[0..child.len], child);
        var st: c.struct_stat = undefined;
        if (c.lstat(&cz, &st) != 0) continue;
        const ftype = st.st_mode & c.S_IFMT;
        if (ftype == c.S_IFLNK) continue;
        if (ftype == c.S_IFDIR) {
            setTreeWritable(child, writable);
        } else if (ftype == c.S_IFREG) {
            const cur: c.mode_t = @intCast(st.st_mode & 0o777);
            const next: c.mode_t = if (writable) (cur | 0o200) else (cur & ~@as(c.mode_t, 0o222));
            if (next != cur) _ = c.chmod(&cz, next);
        }
    }
}

pub fn configDirPath(out: *[4096]u8) ?[]const u8 {
    if (envSlice("XDG_CONFIG_HOME")) |xdg| {
        return std.fmt.bufPrint(out, "{s}/coact", .{xdg}) catch null;
    }
    if (envSlice("HOME")) |home| {
        return std.fmt.bufPrint(out, "{s}/.config/coact", .{home}) catch null;
    }
    return null;
}

fn configFilePath(out: *[4096]u8) ?[]const u8 {
    var dir_buf: [4096]u8 = undefined;
    const dir = configDirPath(&dir_buf) orelse return null;
    return std.fmt.bufPrint(out, "{s}/config.json", .{dir}) catch null;
}

pub fn seshLinksDirPath(out: *[4096]u8) ?[]const u8 {
    if (envSlice("XDG_STATE_HOME")) |xdg| {
        return std.fmt.bufPrint(out, "{s}/coact/sesh-links", .{xdg}) catch null;
    }
    if (envSlice("HOME")) |home| {
        return std.fmt.bufPrint(out, "{s}/.local/state/coact/sesh-links", .{home}) catch null;
    }
    return null;
}

fn seshLinkPath(dir_canon: []const u8, out: *[4096]u8) ?[]const u8 {
    var hash_buf: [65]u8 = undefined;
    const h = account.hashBuf(dir_canon, &hash_buf);
    var dir_buf: [4096]u8 = undefined;
    const dir = seshLinksDirPath(&dir_buf) orelse return null;
    return std.fmt.bufPrint(out, "{s}/{s}.json", .{ dir, h }) catch null;
}

pub const SeshLink = struct {
    dir: []u8,
    server: []u8,
    sesh_id: []u8,
    remote_url: []u8,

    pub fn deinit(self: *SeshLink) void {
        rt.allocator.free(self.dir);
        rt.allocator.free(self.server);
        rt.allocator.free(self.sesh_id);
        rt.allocator.free(self.remote_url);
    }
};

fn readSeshLinkExact(dir_canon: []const u8) ?SeshLink {
    var link_buf: [4096]u8 = undefined;
    const link_path = seshLinkPath(dir_canon, &link_buf) orelse return null;
    const raw = readFileAlloc(link_path, 64 * 1024) orelse return null;
    defer rt.allocator.free(raw);

    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, raw, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;

    const srv = jsonStringField(parsed.value.object, "server") orelse return null;
    const sid = jsonStringField(parsed.value.object, "sesh_id") orelse return null;
    const rurl = jsonStringField(parsed.value.object, "remote_url") orelse return null;
    const saved_dir = jsonStringField(parsed.value.object, "dir") orelse dir_canon;

    return .{
        .dir = rt.allocator.dupe(u8, saved_dir) catch return null,
        .server = rt.allocator.dupe(u8, srv) catch return null,
        .sesh_id = rt.allocator.dupe(u8, sid) catch return null,
        .remote_url = rt.allocator.dupe(u8, rurl) catch return null,
    };
}

/// Walk up from `cwd_canon` to `/` returning the innermost linked sesh directory, if any.
pub fn findEnclosingSesh(cwd_canon: []const u8) ?SeshLink {
    var cur = cwd_canon;
    while (cur.len > 0) {
        if (readSeshLinkExact(cur)) |link| return link;
        if (std.mem.eql(u8, cur, "/")) break;
        const parent = std.fs.path.dirname(cur) orelse break;
        if (std.mem.eql(u8, parent, cur)) break;
        cur = parent;
    }
    return null;
}

/// Return canonical paths of all OTHER linked sesh directories (for no-bleed Seatbelt fencing).
pub fn listOtherSeshDirs(exclude_dir: []const u8) [][]u8 {
    var out: std.ArrayList([]u8) = .empty;
    var links_buf: [4096]u8 = undefined;
    const links_dir = seshLinksDirPath(&links_buf) orelse return out.toOwnedSlice(rt.allocator) catch &.{};
    var dir_z: [4096:0]u8 = @splat(0);
    if (links_dir.len >= dir_z.len) return &.{};
    @memcpy(dir_z[0..links_dir.len], links_dir);
    const dir = c.opendir(&dir_z) orelse return &.{};
    defer _ = c.closedir(dir);

    while (c.readdir(dir)) |entry| {
        const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
        if (!std.mem.endsWith(u8, name, ".json")) continue;
        const full = std.fmt.allocPrint(rt.allocator, "{s}/{s}", .{ links_dir, name }) catch continue;
        defer rt.allocator.free(full);
        const raw = readFileAlloc(full, 64 * 1024) orelse continue;
        defer rt.allocator.free(raw);
        var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, raw, .{}) catch continue;
        defer parsed.deinit();
        if (parsed.value != .object) continue;
        const d = jsonStringField(parsed.value.object, "dir") orelse continue;
        if (d.len == 0 or std.mem.eql(u8, d, exclude_dir)) continue;
        const copy = rt.allocator.dupe(u8, d) catch continue;
        out.append(rt.allocator, copy) catch {
            rt.allocator.free(copy);
            continue;
        };
    }
    return out.toOwnedSlice(rt.allocator) catch {
        for (out.items) |s| rt.allocator.free(s);
        out.deinit(rt.allocator);
        return &.{};
    };
}

fn isDirectoryEmpty(dir_canon: []const u8) bool {
    var dir_z: [4096:0]u8 = @splat(0);
    if (dir_canon.len >= dir_z.len) return false;
    @memcpy(dir_z[0..dir_canon.len], dir_canon);
    const dir = c.opendir(&dir_z) orelse return false;
    defer _ = c.closedir(dir);
    while (c.readdir(dir)) |entry| {
        const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        return false;
    }
    return true;
}

fn runGitCapture(dir_canon: []const u8, git_args: []const []const u8, out_buf: []u8) ?[]const u8 {
    var pfd: [2]c_int = .{ -1, -1 };
    if (c.pipe(&pfd) != 0) return null;
    const pid = c.fork();
    if (pid < 0) {
        _ = c.close(pfd[0]);
        _ = c.close(pfd[1]);
        return null;
    }
    if (pid == 0) {
        _ = c.close(pfd[0]);
        _ = c.dup2(pfd[1], c.STDOUT_FILENO);
        _ = c.close(pfd[1]);
        const devnull = c.open("/dev/null", c.O_WRONLY);
        if (devnull >= 0) {
            _ = c.dup2(devnull, c.STDERR_FILENO);
            _ = c.close(devnull);
        }
        var dir_z: [4096:0]u8 = @splat(0);
        rt.copyStrZ(&dir_z, dir_canon);
        if (c.chdir(&dir_z) != 0) c._exit(126);
        const exec_argv = rt.allocator.alloc(?[*:0]u8, git_args.len + 2) catch c._exit(1);
        var git_cmd = "git".*;
        exec_argv[0] = @ptrCast(&git_cmd);
        for (git_args, 0..) |a, k| {
            const dup = rt.allocator.dupeSentinel(u8, a, 0) catch c._exit(1);
            exec_argv[k + 1] = dup.ptr;
        }
        exec_argv[git_args.len + 1] = null;
        _ = c.execvp(exec_argv[0].?, @ptrCast(exec_argv.ptr));
        c._exit(127);
    }
    _ = c.close(pfd[1]);
    var total: usize = 0;
    while (total < out_buf.len) {
        const n = c.read(pfd[0], out_buf[total..].ptr, out_buf.len - total);
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n <= 0) break;
        total += @intCast(n);
    }
    _ = c.close(pfd[0]);
    var st: c_int = 0;
    while (true) {
        const r = c.waitpid(pid, &st, 0);
        if (r == pid or (r < 0 and rt.errnoVal() != c.EINTR)) break;
    }
    if ((st & 0x7f) != 0 or ((st >> 8) & 0xff) != 0) return null;
    return std.mem.trim(u8, out_buf[0..total], " \t\r\n");
}

fn autoCloneBaseRepo(
    dir_canon: []const u8,
    clone_url: []const u8,
    provider: ?[]const u8,
    repo: ?[]const u8,
    branch: ?[]const u8,
    base_commit_sha: []const u8,
    err: *Err,
) Fail!void {
    var msg_buf: [512]u8 = undefined;
    if (std.fmt.bufPrint(&msg_buf, "coact: cloning {s} into {s}...\n", .{ clone_url, dir_canon })) |m|
        writeErr(m)
    else |_| {}

    var rc: c_int = if (branch) |br|
        runLocalGit(dir_canon, &.{ "clone", "--quiet", "--branch", br, clone_url, "." })
    else
        runLocalGit(dir_canon, &.{ "clone", "--quiet", clone_url, "." });

    // If HTTPS clone fails for a private GitHub/GitLab repo, fall back to SSH automatically.
    if (rc != 0 and provider != null and repo != null and std.mem.startsWith(u8, clone_url, "https://")) {
        const host: ?[]const u8 = if (std.mem.eql(u8, provider.?, "github"))
            "github.com"
        else if (std.mem.eql(u8, provider.?, "gitlab"))
            "gitlab.com"
        else
            null;
        if (host) |h| {
            const ssh_url = std.fmt.allocPrint(rt.allocator, "git@{s}:{s}.git", .{ h, repo.? }) catch return err.oom();
            defer rt.allocator.free(ssh_url);
            if (std.fmt.bufPrint(&msg_buf, "coact: HTTPS clone failed; retrying via SSH ({s})...\n", .{ssh_url})) |m|
                writeErr(m)
            else |_| {}
            rc = if (branch) |br|
                runLocalGit(dir_canon, &.{ "clone", "--quiet", "--branch", br, ssh_url, "." })
            else
                runLocalGit(dir_canon, &.{ "clone", "--quiet", ssh_url, "." });
        }
    }

    if (rc != 0) {
        return err.set(500, "Auto-clone failed; clone the repo manually at the base commit and re-run `coact sesh join`");
    }

    // Ensure cloned HEAD matches the sesh's exact base_commit_sha (stay on branch if it already matches).
    var head_buf: [256]u8 = undefined;
    const cloned_head = runGitCapture(dir_canon, &.{ "rev-parse", "--verify", "HEAD" }, &head_buf);
    if (cloned_head == null or !std.mem.eql(u8, cloned_head.?, base_commit_sha)) {
        if (runLocalGit(dir_canon, &.{ "checkout", "--quiet", "--detach", base_commit_sha }) != 0) {
            return err.set(500, "Cloned repository could not checkout the sesh base commit SHA");
        }
    }
}

fn fastForwardLocalRepo(dir_canon: []const u8, target_sha: []const u8) void {
    if (target_sha.len < 7) return;
    var git_z: [4096:0]u8 = @splat(0);
    _ = rt.bufPrintZ(&git_z, "{s}/.git", .{dir_canon}) catch return;
    var st: c.struct_stat = undefined;
    if (c.lstat(&git_z, &st) != 0) return;

    var head_buf: [256]u8 = undefined;
    if (runGitCapture(dir_canon, &.{ "rev-parse", "--verify", "HEAD" }, &head_buf)) |head| {
        if (std.mem.eql(u8, head, target_sha)) return;
    }

    setTreeWritable(dir_canon, true);
    defer setTreeWritable(dir_canon, false);
    _ = runLocalGit(dir_canon, &.{ "fetch", "--quiet", "origin" });
    var check_buf: [64]u8 = undefined;
    var spec_buf: [128]u8 = undefined;
    const obj_spec = std.fmt.bufPrint(&spec_buf, "{s}^{{commit}}", .{target_sha}) catch return;
    if (runGitCapture(dir_canon, &.{ "rev-parse", "--verify", "--quiet", obj_spec }, &check_buf) != null) {
        _ = runLocalGit(dir_canon, &.{ "reset", "--hard", "--quiet", target_sha });
    }
}

fn verifyFirstTimeJoinDir(
    dir_canon: []const u8,
    sesh_id: []const u8,
    base_commit_sha: ?[]const u8,
    err: *Err,
) Fail!void {
    if (findEnclosingSesh(dir_canon)) |existing| {
        var ex = existing;
        defer ex.deinit();
        if (std.mem.eql(u8, ex.dir, dir_canon) and std.mem.eql(u8, ex.sesh_id, sesh_id)) {
            return; // Already linked to this exact sesh
        }
        return err.set(400, "Directory is already inside another active sesh; run `coact sesh leave` first or use a separate directory");
    }

    if (isDirectoryEmpty(dir_canon)) return;

    const expected_sha = base_commit_sha orelse
        return err.set(400, "First-time join requires an empty directory (or pass --dir <empty-dir>)");

    var head_buf: [256]u8 = undefined;
    const local_head = runGitCapture(dir_canon, &.{ "rev-parse", "--verify", "HEAD" }, &head_buf) orelse
        return err.set(400, "First-time join requires an empty directory or a git clone matching the sesh base commit");
    if (!std.mem.eql(u8, local_head, expected_sha)) {
        const msg = std.fmt.allocPrint(
            rt.allocator,
            "Local git HEAD ({s}) does not match sesh base commit ({s}); checkout {s} or join in an empty directory",
            .{ local_head, expected_sha, expected_sha },
        ) catch return err.oom();
        return err.setOwned(400, msg);
    }
    var status_buf: [4096]u8 = undefined;
    const porcelain = runGitCapture(dir_canon, &.{ "status", "--porcelain" }, &status_buf) orelse
        return err.set(400, "Cannot inspect local git status");
    if (porcelain.len > 0) {
        return err.set(400, "Local git repo has uncommitted changes; commit/stash them or join in an empty directory");
    }
}

pub fn resolveTokenForServer(server: []const u8, err: *Err) Fail![]u8 {
    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();
    const auth = try ensureAuth(&client, server, err);
    defer rt.allocator.free(auth.server);
    return auth.token;
}

pub const WatchSeshConfig = struct {
    watch_url: []u8,
    token: []u8,
    join_token: ?[]u8,

    pub fn deinit(self: *WatchSeshConfig) void {
        rt.allocator.free(self.watch_url);
        rt.allocator.free(self.token);
        if (self.join_token) |jt| rt.allocator.free(jt);
    }
};

/// Parse `coact watch sesh --id <ID> [--server URL] [--token <32-HEX>]` (or `coact watch --id <ID>`).
/// Returns null if the user ran plain local `coact watch`.
pub fn maybePrepareWatchSesh(args: []const []const u8, err: *Err) Fail!?WatchSeshConfig {
    if (args.len <= 2) return null;
    const is_sesh_sub = std.mem.eql(u8, args[2], "sesh");
    var has_id_flag = false;
    for (args[2..]) |a| {
        if (std.mem.eql(u8, a, "--id")) {
            has_id_flag = true;
            break;
        }
    }
    if (!is_sesh_sub and !has_id_flag) return null;

    var target_opt: ?[]const u8 = null;
    var server_override: ?[]const u8 = null;
    var join_token_opt: ?[]const u8 = null;
    var i: usize = if (is_sesh_sub) 3 else 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--id") and i + 1 < args.len) {
            target_opt = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--server") and i + 1 < args.len) {
            server_override = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--token") and i + 1 < args.len) {
            join_token_opt = args[i + 1];
            i += 1;
        } else if (args[i].len > 0 and args[i][0] != '-' and target_opt == null) {
            target_opt = args[i];
        }
    }

    var owned_id: ?[]u8 = null;
    defer if (owned_id) |x| rt.allocator.free(x);
    var owned_srv: ?[]u8 = null;
    defer if (owned_srv) |x| rt.allocator.free(x);

    const sesh_id: []const u8 = if (target_opt) |t| blk: {
        const pt = try parseSeshTarget(t, server_override, err);
        owned_srv = pt.server;
        owned_id = pt.sesh_id;
        break :blk pt.sesh_id;
    } else blk: {
        var cwd_buf: [4096:0]u8 = @splat(0);
        if (c.getcwd(&cwd_buf, cwd_buf.len) == null)
            return err.set(400, "usage: coact watch sesh --id <AAAAAAAA> [--server URL] [--token <32-HEX>]");
        var dir_buf: [4096:0]u8 = @splat(0);
        const dir_canon = canonicalDir(std.mem.sliceTo(&cwd_buf, 0), &dir_buf) orelse
            return err.set(400, "usage: coact watch sesh --id <AAAAAAAA> [--server URL] [--token <32-HEX>]");
        const link = findEnclosingSesh(dir_canon) orelse
            return err.set(400, "Not inside a linked sesh directory; pass `coact watch sesh --id <AAAAAAAA>`");
        defer {
            rt.allocator.free(link.dir);
            rt.allocator.free(link.remote_url);
        }
        owned_srv = link.server;
        owned_id = link.sesh_id;
        break :blk link.sesh_id;
    };

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    const auth = try ensureAuth(&client, server_override orelse owned_srv, err);
    defer rt.allocator.free(auth.server);

    const watch_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/events", .{ auth.server, sesh_id }) catch {
        rt.allocator.free(auth.token);
        return err.oom();
    };
    const jt = if (join_token_opt) |j| (rt.allocator.dupe(u8, j) catch {
        rt.allocator.free(watch_url);
        rt.allocator.free(auth.token);
        return err.oom();
    }) else null;
    return .{
        .watch_url = watch_url,
        .token = auth.token,
        .join_token = jt,
    };
}

fn canonicalDir(path: []const u8, out: *[4096:0]u8) ?[]const u8 {
    var in_z: [4096:0]u8 = @splat(0);
    if (path.len >= in_z.len) return null;
    @memcpy(in_z[0..path.len], path);
    if (c.realpath(&in_z, out) == null) return null;
    return std.mem.sliceTo(out, 0);
}

const HttpResp = struct {
    status: u16,
    body: []u8,
    fn deinit(self: *HttpResp) void {
        rt.allocator.free(self.body);
    }
};

fn httpRequest(
    client: *std.http.Client,
    method: std.http.Method,
    url: []const u8,
    bearer_token: ?[]const u8,
    content_type: ?[]const u8,
    extra_headers: []const std.http.Header,
    body: ?[]const u8,
    err: *Err,
) Fail!HttpResp {
    const uri = std.Uri.parse(url) catch return err.set(400, "Invalid server URL");
    var auth_buf: [512]u8 = undefined;
    const auth_hdr: std.http.Client.Request.Headers.Value = if (bearer_token) |tok|
        .{ .override = std.fmt.bufPrint(&auth_buf, "Bearer {s}", .{tok}) catch return err.set(400, "Token too long") }
    else
        .omit;

    var req = client.request(method, uri, .{
        .redirect_behavior = .unhandled,
        .keep_alive = false,
        .headers = .{
            .authorization = auth_hdr,
            .content_type = if (content_type) |ct| .{ .override = ct } else .omit,
            .accept_encoding = .omit,
        },
        .extra_headers = extra_headers,
    }) catch return err.set(502, "Cannot connect to coact server");
    defer req.deinit();

    if (body) |b| {
        req.transfer_encoding = .{ .content_length = b.len };
        var bw = req.sendBodyUnflushed(&.{}) catch return err.set(502, "Failed sending request body");
        if (b.len > 0) bw.writer.writeAll(b) catch return err.set(502, "Failed writing request body");
        bw.end() catch return err.set(502, "Failed finishing request body");
        if (req.connection) |conn| conn.flush() catch return err.set(502, "Failed flushing request");
    } else {
        req.sendBodiless() catch return err.set(502, "Failed sending request");
    }

    var resp = req.receiveHead(&.{}) catch return err.set(502, "Failed reading server response");
    const status: u16 = @intFromEnum(resp.head.status);
    var transfer_buf: [8192]u8 = undefined;
    const reader = resp.reader(&transfer_buf);
    const max_read = account.frameLimit();
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(rt.allocator);
    var chunk: [16384]u8 = undefined;
    while (out.items.len < max_read) {
        const want = @min(chunk.len, max_read - out.items.len);
        const n = reader.readSliceShort(chunk[0..want]) catch return err.set(502, "Failed reading response body");
        if (n == 0) break;
        out.appendSlice(rt.allocator, chunk[0..n]) catch return err.oom();
    }
    return .{ .status = status, .body = out.toOwnedSlice(rt.allocator) catch return err.oom() };
}

fn jsonStringField(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

fn jsonIntField(obj: std.json.ObjectMap, key: []const u8) ?i64 {
    const v = obj.get(key) orelse return null;
    return if (v == .integer) v.integer else null;
}

const AuthState = struct {
    server: []u8,
    token: []u8,
    fn deinit(self: *AuthState) void {
        rt.allocator.free(self.server);
        rt.allocator.free(self.token);
    }
};

fn trimSlash(s: []const u8) []const u8 {
    return std.mem.trimEnd(u8, s, "/");
}

/// Resolve server URL and API token (auto-registering via POST /auth/register on first use).
fn ensureAuth(client: *std.http.Client, server_override: ?[]const u8, err: *Err) Fail!AuthState {
    var cfg_path_buf: [4096]u8 = undefined;
    const cfg_path = configFilePath(&cfg_path_buf);

    var saved_server: ?[]u8 = null;
    defer if (saved_server) |s| rt.allocator.free(s);
    var saved_token: ?[]u8 = null;
    defer if (saved_token) |t| rt.allocator.free(t);

    if (cfg_path) |p| {
        if (readFileAlloc(p, 64 * 1024)) |raw| {
            defer rt.allocator.free(raw);
            if (std.json.parseFromSlice(std.json.Value, rt.allocator, raw, .{})) |parsed| {
                defer parsed.deinit();
                if (parsed.value == .object) {
                    if (jsonStringField(parsed.value.object, "server")) |s|
                        saved_server = rt.allocator.dupe(u8, trimSlash(s)) catch null;
                    if (jsonStringField(parsed.value.object, "token")) |t|
                        saved_token = rt.allocator.dupe(u8, t) catch null;
                }
            } else |_| {}
        }
    }

    const chosen_server = trimSlash(server_override orelse envSlice("COACT_SERVER") orelse saved_server orelse "https://coact.ing");
    const env_token = envSlice("COACT_TOKEN");
    if (env_token) |tok| {
        return .{
            .server = rt.allocator.dupe(u8, chosen_server) catch return err.oom(),
            .token = rt.allocator.dupe(u8, tok) catch return err.oom(),
        };
    }
    if (saved_token != null and saved_server != null and std.mem.eql(u8, saved_server.?, chosen_server)) {
        return .{
            .server = rt.allocator.dupe(u8, chosen_server) catch return err.oom(),
            .token = rt.allocator.dupe(u8, saved_token.?) catch return err.oom(),
        };
    }

    // Auto-register a new account on this server.
    const reg_url = std.fmt.allocPrint(rt.allocator, "{s}/auth/register", .{chosen_server}) catch return err.oom();
    defer rt.allocator.free(reg_url);
    var resp = try httpRequest(client, .POST, reg_url, null, "application/json", &.{}, "{}", err);
    defer resp.deinit();
    if (resp.status < 200 or resp.status >= 300) {
        return err.set(resp.status, "Failed to register with coact server");
    }
    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, resp.body, .{}) catch
        return err.set(502, "Invalid registration response");
    defer parsed.deinit();
    if (parsed.value != .object) return err.set(502, "Invalid registration response");

    const api_token = jsonStringField(parsed.value.object, "api_token") orelse
        return err.set(502, "Server did not return api_token");
    const deposit_addr = jsonStringField(parsed.value.object, "deposit_address") orelse "";
    const user_id = jsonStringField(parsed.value.object, "user_id") orelse "";

    if (cfg_path) |p| {
        var out: std.Io.Writer.Allocating = .init(rt.allocator);
        defer out.deinit();
        std.json.Stringify.value(.{
            .server = activity.LossyStr{ .s = chosen_server },
            .token = activity.LossyStr{ .s = api_token },
            .user_id = activity.LossyStr{ .s = user_id },
            .deposit_address = activity.LossyStr{ .s = deposit_addr },
        }, .{}, &out.writer) catch {};
        _ = writeFileMode(p, out.written(), 0o600);
    }
    if (deposit_addr.len > 0) {
        var msg_buf: [256]u8 = undefined;
        if (std.fmt.bufPrint(&msg_buf, "coact: registered account (Base USDC deposit address: {s})\n", .{deposit_addr})) |m|
            writeErr(m)
        else |_| {}
    }

    return .{
        .server = rt.allocator.dupe(u8, chosen_server) catch return err.oom(),
        .token = rt.allocator.dupe(u8, api_token) catch return err.oom(),
    };
}

fn percentEncodePath(rel: []const u8, err: *Err) Fail![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(rt.allocator);
    const hex = "0123456789ABCDEF";
    for (rel) |ch| {
        const unreserved = (ch >= 'A' and ch <= 'Z') or (ch >= 'a' and ch <= 'z') or
            (ch >= '0' and ch <= '9') or ch == '-' or ch == '_' or ch == '.' or ch == '~' or ch == '/';
        if (unreserved) {
            out.append(rt.allocator, ch) catch return err.oom();
        } else {
            out.append(rt.allocator, '%') catch return err.oom();
            out.append(rt.allocator, hex[(ch >> 4) & 0xF]) catch return err.oom();
            out.append(rt.allocator, hex[ch & 0xF]) catch return err.oom();
        }
    }
    return out.toOwnedSlice(rt.allocator) catch return err.oom();
}

fn isInternalSidecar(name: []const u8) bool {
    if (name.len > 4 and name[0] == '.' and std.mem.endsWith(u8, name, ".nab")) return true;
    if (std.mem.endsWith(u8, name, ".alock")) return true;
    if (std.mem.indexOf(u8, name, ".alock-") != null) return true;
    if (std.mem.indexOf(u8, name, ".pending-") != null) return true;
    return false;
}

fn uploadTree(
    client: *std.http.Client,
    server: []const u8,
    token: []const u8,
    sesh_id: []const u8,
    abs_dir: []const u8,
    rel_prefix: []const u8,
    excludes: []const []const u8,
    uploaded_count: *u64,
    last_bytes_used: *u64,
    err: *Err,
) Fail!void {
    var dir_z: [4096:0]u8 = @splat(0);
    if (abs_dir.len >= dir_z.len) return err.set(400, "Directory path too long");
    @memcpy(dir_z[0..abs_dir.len], abs_dir);
    const dir = c.opendir(&dir_z) orelse return err.set(400, "Cannot open directory");
    defer _ = c.closedir(dir);

    while (c.readdir(dir)) |entry| {
        const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        if (isInternalSidecar(name)) continue;
        var excluded = false;
        for (excludes) |ex| {
            if (std.mem.eql(u8, name, ex)) {
                excluded = true;
                break;
            }
        }
        if (excluded) continue;

        const child_abs = std.fmt.allocPrint(rt.allocator, "{s}/{s}", .{ abs_dir, name }) catch return err.oom();
        defer rt.allocator.free(child_abs);
        const child_rel = if (rel_prefix.len == 0)
            rt.allocator.dupe(u8, name) catch return err.oom()
        else
            std.fmt.allocPrint(rt.allocator, "{s}/{s}", .{ rel_prefix, name }) catch return err.oom();
        defer rt.allocator.free(child_rel);

        var st_z: [4096:0]u8 = @splat(0);
        if (child_abs.len >= st_z.len) continue;
        @memcpy(st_z[0..child_abs.len], child_abs);
        var st: c.struct_stat = undefined;
        if (c.lstat(&st_z, &st) != 0) continue;
        const ftype = st.st_mode & c.S_IFMT;
        if (ftype == c.S_IFLNK) continue;
        if (ftype == c.S_IFDIR) {
            try uploadTree(client, server, token, sesh_id, child_abs, child_rel, excludes, uploaded_count, last_bytes_used, err);
        } else if (ftype == c.S_IFREG) {
            const data = readFileAlloc(child_abs, account.frameLimit()) orelse
                return err.set(400, "Cannot read file for sesh upload");
            defer rt.allocator.free(data);

            const enc_rel = try percentEncodePath(child_rel, err);
            defer rt.allocator.free(enc_rel);
            const put_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/files/{s}", .{ server, sesh_id, enc_rel }) catch return err.oom();
            defer rt.allocator.free(put_url);

            var mode_buf: [16]u8 = undefined;
            const mode_str = std.fmt.bufPrint(&mode_buf, "{o}", .{@as(u32, @intCast(st.st_mode & 0o777))}) catch "644";
            var resp = try httpRequest(
                client,
                .PUT,
                put_url,
                token,
                "application/octet-stream",
                &.{.{ .name = "x-coact-mode", .value = mode_str }},
                data,
                err,
            );
            defer resp.deinit();
            if (resp.status == 402) {
                return err.set(402, "Payment required (402): storage/network overage exceeds free tier and USDC balance; run `coact billing` to top up");
            }
            if (resp.status < 200 or resp.status >= 300) {
                return err.set(resp.status, "Failed uploading file to sesh");
            }
            if (std.json.parseFromSlice(std.json.Value, rt.allocator, resp.body, .{})) |parsed| {
                defer parsed.deinit();
                if (parsed.value == .object) {
                    if (jsonIntField(parsed.value.object, "bytes_used")) |bu| {
                        if (bu >= 0) last_bytes_used.* = @intCast(bu);
                    }
                }
            } else |_| {}
            uploaded_count.* += 1;
        }
    }
}

fn syncManifestFiles(
    client: *std.http.Client,
    server: []const u8,
    token: []const u8,
    sesh_id: []const u8,
    dest_dir: []const u8,
    files_val: std.json.Value,
    write_capped: bool,
    err: *Err,
) Fail!struct { synced: u64, total: u64 } {
    if (files_val != .array) return .{ .synced = 0, .total = 0 };
    var synced: u64 = 0;
    const total: u64 = files_val.array.items.len;

    for (files_val.array.items) |item| {
        if (item != .object) continue;
        const rel = jsonStringField(item.object, "path") orelse continue;
        const remote_hash = jsonStringField(item.object, "blake3") orelse "";
        const mode_i = jsonIntField(item.object, "mode") orelse 0o644;
        if (rel.len == 0 or rel[0] == '/' or std.mem.indexOf(u8, rel, "..") != null) continue;

        const local_path = std.fmt.allocPrint(rt.allocator, "{s}/{s}", .{ dest_dir, rel }) catch return err.oom();
        defer rt.allocator.free(local_path);

        // Skip download when local BLAKE3-256 already matches remote manifest.
        var local_z: [4096:0]u8 = @splat(0);
        if (local_path.len < local_z.len) {
            @memcpy(local_z[0..local_path.len], local_path);
            var hbuf: [65]u8 = undefined;
            if (remote_hash.len == 64 and io.hashPath(&local_z, account.frameLimit(), &hbuf)) {
                if (std.mem.eql(u8, hbuf[0..64], remote_hash)) continue;
            }
        }

        const enc_rel = try percentEncodePath(rel, err);
        defer rt.allocator.free(enc_rel);
        const get_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/files/{s}", .{ server, sesh_id, enc_rel }) catch return err.oom();
        defer rt.allocator.free(get_url);

        var resp = try httpRequest(client, .GET, get_url, token, null, &.{}, null, err);
        defer resp.deinit();
        if (resp.status == 402) {
            return err.set(402, "Payment required (402): network overage exceeds free tier and USDC balance; run `coact billing` to top up");
        }
        if (resp.status < 200 or resp.status >= 300) {
            return err.set(resp.status, "Failed downloading file from sesh");
        }
        var safe_mode: c.mode_t = @intCast(if (mode_i > 0 and mode_i <= 0o777) mode_i else 0o644);
        if (write_capped) safe_mode &= ~@as(c.mode_t, 0o222);
        if (!writeFileMode(local_path, resp.body, safe_mode)) {
            return err.set(500, "Failed writing synced file to local directory");
        }
        synced += 1;
    }

    return .{ .synced = synced, .total = total };
}

fn saveSeshLink(dir_canon: []const u8, server: []const u8, sesh_id: []const u8, remote_url: []const u8) void {
    var link_buf: [4096]u8 = undefined;
    const link_path = seshLinkPath(dir_canon, &link_buf) orelse return;
    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer out.deinit();
    std.json.Stringify.value(.{
        .dir = activity.LossyStr{ .s = dir_canon },
        .server = activity.LossyStr{ .s = server },
        .sesh_id = activity.LossyStr{ .s = sesh_id },
        .remote_url = activity.LossyStr{ .s = remote_url },
    }, .{}, &out.writer) catch return;
    _ = writeFileMode(link_path, out.written(), 0o600);
}

fn parseSeshTarget(target: []const u8, fallback_server: ?[]const u8, err: *Err) Fail!struct { server: ?[]u8, sesh_id: []u8 } {
    // Form 1: bare 8-hex sesh ID (e.g. 34ABABA1)
    if (isValidSeshId(target)) {
        return .{
            .server = if (fallback_server) |s| (rt.allocator.dupe(u8, trimSlash(s)) catch return err.oom()) else null,
            .sesh_id = rt.allocator.dupe(u8, target) catch return err.oom(),
        };
    }
    // Form 2: URL containing /sesh/<ID> (e.g. https://coact.ing/sesh/34ABABA1 or coact.ing/sesh/34ABABA1)
    const marker = "/sesh/";
    const idx = std.mem.indexOf(u8, target, marker) orelse
        return err.set(400, "Expected sesh ID ([0-9A-F]{8}) or URL ending in /sesh/<ID>");
    const origin = trimSlash(target[0..idx]);
    const rest = trimSlash(target[idx + marker.len ..]);
    const id = if (std.mem.indexOfScalar(u8, rest, '/')) |sl| rest[0..sl] else rest;
    if (!isValidSeshId(id)) return err.set(400, "Invalid sesh ID in URL (expected [0-9A-F]{8})");
    const server_out = if (origin.len == 0)
        rt.allocator.dupe(u8, fallback_server orelse "https://coact.ing") catch return err.oom()
    else if (std.mem.startsWith(u8, origin, "http://") or std.mem.startsWith(u8, origin, "https://"))
        rt.allocator.dupe(u8, origin) catch return err.oom()
    else
        std.fmt.allocPrint(rt.allocator, "https://{s}", .{origin}) catch return err.oom();
    return .{
        .server = server_out,
        .sesh_id = rt.allocator.dupe(u8, id) catch return err.oom(),
    };
}

fn startRemoteBridge(
    dir_canon: []const u8,
    sock_z: [:0]const u8,
    remote_url: []const u8,
    auth_header: []const u8,
    control_write_out: *c_int,
    err: *Err,
) Fail!c.pid_t {
    var ctrl: [2]c_int = .{ -1, -1 };
    var ready_pipe: [2]c_int = .{ -1, -1 };
    if (c.pipe(&ctrl) != 0) return err.set(500, "Cannot open bridge control pipe");
    if (c.pipe(&ready_pipe) != 0) {
        _ = c.close(ctrl[0]);
        _ = c.close(ctrl[1]);
        return err.set(500, "Cannot open bridge ready pipe");
    }

    const pid = c.fork();
    if (pid < 0) {
        _ = c.close(ctrl[0]);
        _ = c.close(ctrl[1]);
        _ = c.close(ready_pipe[0]);
        _ = c.close(ready_pipe[1]);
        return err.set(500, "Cannot fork remote bridge");
    }
    if (pid == 0) {
        _ = c.close(ctrl[1]);
        _ = c.close(ready_pipe[0]);
        _ = c.dup2(ctrl[0], c.STDIN_FILENO);
        _ = c.dup2(ready_pipe[1], c.STDOUT_FILENO);
        _ = c.close(ctrl[0]);
        _ = c.close(ready_pipe[1]);
        _ = c.setsid();
        var berr: Err = .{};
        transport.serveLoop(dir_canon, sock_z, c.getuid(), remote_url, auth_header, true, &berr) catch {
            stderrLine(berr.message);
            c._exit(1);
        };
        c._exit(0);
    }

    _ = c.close(ctrl[0]);
    _ = c.close(ready_pipe[1]);

    var buf: [256]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const r = c.read(ready_pipe[0], &buf[n], 1);
        if (r < 0 and rt.errnoVal() == c.EINTR) continue;
        if (r <= 0) break;
        if (buf[n] == '\n') break;
        n += 1;
    }
    _ = c.close(ready_pipe[0]);
    if (n == 0 or std.mem.indexOf(u8, buf[0..n], "\"ready\":true") == null) {
        _ = c.close(ctrl[1]);
        var st: c_int = 0;
        _ = c.waitpid(pid, &st, 0);
        return err.set(502, "Remote bridge did not become ready (check connection and USDC credit balance)");
    }
    control_write_out.* = ctrl[1];
    return pid;
}

fn stopRemoteBridge(control_write: c_int, pid: c.pid_t) void {
    if (control_write >= 0) _ = c.close(control_write);
    if (pid <= 0) return;
    var status: c_int = 0;
    while (true) {
        const r = c.waitpid(pid, &status, 0);
        if (r == pid or (r < 0 and rt.errnoVal() != c.EINTR)) break;
    }
}

fn cmdBilling(args: []const []const u8, err: *Err) Fail!void {
    var server_override: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--server") and i + 1 < args.len) {
            server_override = args[i + 1];
            i += 1;
        }
    }

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    var auth = try ensureAuth(&client, server_override, err);
    defer auth.deinit();

    const url = std.fmt.allocPrint(rt.allocator, "{s}/billing/deposit-address", .{auth.server}) catch return err.oom();
    defer rt.allocator.free(url);
    var resp = try httpRequest(&client, .GET, url, auth.token, null, &.{}, null, err);
    defer resp.deinit();
    if (resp.status < 200 or resp.status >= 300) {
        return err.set(resp.status, "Failed fetching billing deposit address");
    }
    stdoutLine(resp.body);
}

fn parseRepoSpec(spec: []const u8) ?struct { provider: []const u8, repo: []const u8 } {
    if (std.mem.startsWith(u8, spec, "github:")) {
        const r = trimSlash(spec["github:".len..]);
        if (r.len > 0) return .{ .provider = "github", .repo = r };
    }
    if (std.mem.startsWith(u8, spec, "gitlab:")) {
        const r = trimSlash(spec["gitlab:".len..]);
        if (r.len > 0) return .{ .provider = "gitlab", .repo = r };
    }
    if (std.mem.startsWith(u8, spec, "https://github.com/")) {
        const r = std.mem.trimEnd(u8, trimSlash(spec["https://github.com/".len..]), ".git");
        if (r.len > 0) return .{ .provider = "github", .repo = r };
    }
    if (std.mem.startsWith(u8, spec, "https://gitlab.com/")) {
        const r = std.mem.trimEnd(u8, trimSlash(spec["https://gitlab.com/".len..]), ".git");
        if (r.len > 0) return .{ .provider = "gitlab", .repo = r };
    }
    return null;
}

fn cmdConnect(args: []const []const u8, err: *Err) Fail!void {
    if (args.len < 3) return err.set(400, "usage: coact connect <github|gitlab> [--token TOKEN] [--server URL]");
    const provider = args[2];
    if (!std.mem.eql(u8, provider, "github") and !std.mem.eql(u8, provider, "gitlab")) {
        return err.set(400, "Unsupported provider (expected github or gitlab)");
    }
    var token_opt: ?[]const u8 = null;
    var server_override: ?[]const u8 = null;
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--token") and i + 1 < args.len) {
            token_opt = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--server") and i + 1 < args.len) {
            server_override = args[i + 1];
            i += 1;
        }
    }

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    var auth = try ensureAuth(&client, server_override, err);
    defer auth.deinit();

    const pat = token_opt orelse
        (if (std.mem.eql(u8, provider, "github")) envSlice("GITHUB_TOKEN") else envSlice("GITLAB_TOKEN"));

    if (pat == null) {
        var msg_buf: [512]u8 = undefined;
        if (std.fmt.bufPrint(&msg_buf, "coact: open in browser to connect {s}: {s}/auth/{s}?token={s}\n", .{ provider, auth.server, provider, auth.token })) |m|
            writeErr(m)
        else |_| {}
        writeErr("coact: or pass --token <PAT> (or set GITHUB_TOKEN / GITLAB_TOKEN)\n");
        return;
    }

    const url = std.fmt.allocPrint(rt.allocator, "{s}/auth/providers/{s}/token", .{ auth.server, provider }) catch return err.oom();
    defer rt.allocator.free(url);
    var body: std.Io.Writer.Allocating = .init(rt.allocator);
    defer body.deinit();
    std.json.Stringify.value(.{ .token = activity.LossyStr{ .s = pat.? } }, .{}, &body.writer) catch return err.oom();

    var resp = try httpRequest(&client, .POST, url, auth.token, "application/json", &.{}, body.written(), err);
    defer resp.deinit();
    if (resp.status < 200 or resp.status >= 300) {
        return err.set(resp.status, "Failed connecting provider token");
    }
    stdoutLine(resp.body);
}

fn cmdSeshNew(args: []const []const u8, err: *Err) Fail!void {
    var dir_arg: []const u8 = ".";
    var server_override: ?[]const u8 = null;
    var repo_spec: ?[]const u8 = null;
    var branch_opt: ?[]const u8 = null;
    var is_private = false;
    var excludes: std.ArrayList([]const u8) = .empty;
    defer excludes.deinit(rt.allocator);

    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--server") and i + 1 < args.len) {
            server_override = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--repo") and i + 1 < args.len) {
            repo_spec = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--branch") and i + 1 < args.len) {
            branch_opt = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--private")) {
            is_private = true;
        } else if (std.mem.eql(u8, args[i], "--exclude") and i + 1 < args.len) {
            excludes.append(rt.allocator, args[i + 1]) catch return err.oom();
            i += 1;
        } else if (args[i].len > 0 and args[i][0] != '-') {
            if (parseRepoSpec(args[i]) != null) {
                repo_spec = args[i];
            } else {
                dir_arg = args[i];
            }
        }
    }

    var dir_buf: [4096:0]u8 = @splat(0);
    const dir_canon = canonicalDir(dir_arg, &dir_buf) orelse
        return err.set(400, "Target directory does not exist");

    if (findEnclosingSesh(dir_canon)) |existing| {
        var ex = existing;
        ex.deinit();
        return err.set(400, "Directory is already inside an active sesh; run `coact sesh leave` first");
    }

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    var auth = try ensureAuth(&client, server_override, err);
    defer auth.deinit();

    const new_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/new", .{auth.server}) catch return err.oom();
    defer rt.allocator.free(new_url);

    var new_body_out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer new_body_out.deinit();
    const parsed_repo = if (repo_spec) |rs| parseRepoSpec(rs) else null;
    if (repo_spec != null and parsed_repo == null) {
        return err.set(400, "Invalid --repo format (expected github:owner/repo or gitlab:group/repo)");
    }
    if (parsed_repo != null) {
        var status_buf: [4096]u8 = undefined;
        if (runGitCapture(dir_canon, &.{ "status", "--porcelain" }, &status_buf)) |porcelain| {
            if (porcelain.len > 0) {
                writeErr("coact: warning: local git repo has uncommitted changes; only edits made through coact are synced in the lazy overlay\n");
            }
        }
    }
    std.json.Stringify.value(.{
        .private = is_private,
        .provider = if (parsed_repo) |pr| activity.LossyStr{ .s = pr.provider } else null,
        .repo = if (parsed_repo) |pr| activity.LossyStr{ .s = pr.repo } else null,
        .branch = if (branch_opt) |br| activity.LossyStr{ .s = br } else null,
    }, .{ .emit_null_optional_fields = false }, &new_body_out.writer) catch return err.oom();

    var resp = try httpRequest(&client, .POST, new_url, auth.token, "application/json", &.{}, new_body_out.written(), err);
    defer resp.deinit();
    if (resp.status < 200 or resp.status >= 300) {
        return err.set(resp.status, "Failed to create sesh");
    }

    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, resp.body, .{}) catch
        return err.set(502, "Invalid /sesh/new response");
    defer parsed.deinit();
    if (parsed.value != .object) return err.set(502, "Invalid /sesh/new response");

    const sesh_id = jsonStringField(parsed.value.object, "sesh_id") orelse
        return err.set(502, "Missing sesh_id");
    const join_token = jsonStringField(parsed.value.object, "join_token") orelse "";
    const sesh_url = jsonStringField(parsed.value.object, "sesh_url") orelse "";
    const remote_url = jsonStringField(parsed.value.object, "remote_url") orelse "";
    const base_sha = jsonStringField(parsed.value.object, "base_commit_sha");
    const branch_res = jsonStringField(parsed.value.object, "branch");

    var uploaded_count: u64 = 0;
    var bytes_used: u64 = 0;
    // Lazy repo overlay seshes start with 0 files on server disk (files hydrate lazily on first lock).
    if (parsed_repo == null) {
        try uploadTree(
            &client,
            auth.server,
            auth.token,
            sesh_id,
            dir_canon,
            "",
            excludes.items,
            &uploaded_count,
            &bytes_used,
            err,
        );
    }

    saveSeshLink(dir_canon, auth.server, sesh_id, remote_url);
    setTreeWritable(dir_canon, false);

    var hint_buf: [512]u8 = undefined;
    if (join_token.len > 0) {
        if (std.fmt.bufPrint(&hint_buf, "coact: share -> coact sesh join {s} --token {s}\n", .{ sesh_url, join_token })) |m|
            writeErr(m)
        else |_| {}
    } else {
        if (std.fmt.bufPrint(&hint_buf, "coact: share -> coact sesh join {s}\n", .{sesh_url})) |m|
            writeErr(m)
        else |_| {}
    }

    try stdoutJson(.{
        .ok = true,
        .sesh_id = activity.LossyStr{ .s = sesh_id },
        .sesh_url = activity.LossyStr{ .s = sesh_url },
        .remote_url = activity.LossyStr{ .s = remote_url },
        .join_token = if (join_token.len > 0) activity.LossyStr{ .s = join_token } else null,
        .branch = if (branch_res) |b| activity.LossyStr{ .s = b } else null,
        .base_commit_sha = if (base_sha) |s| activity.LossyStr{ .s = s } else null,
        .lazy_overlay = parsed_repo != null,
        .files_uploaded = uploaded_count,
        .bytes_used = bytes_used,
    }, err);
}

fn cmdSeshJoin(args: []const []const u8, sub_idx: usize, preset_id: ?[]const u8, self_argv0: []const u8, err: *Err) Fail!c_int {
    var target_opt: ?[]const u8 = preset_id;
    var join_token: []const u8 = "";
    var dir_opt: ?[]const u8 = null;
    var server_override: ?[]const u8 = null;
    var serve_foreground = false;
    var no_clone = envSlice("COACT_NO_AUTO_CLONE") != null;
    var cmd_start: ?usize = null;

    var i: usize = sub_idx + 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--")) {
            if (i + 1 < args.len) cmd_start = i + 1;
            break;
        } else if (std.mem.eql(u8, args[i], "--id") and i + 1 < args.len) {
            target_opt = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--token") and i + 1 < args.len) {
            join_token = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            dir_opt = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--server") and i + 1 < args.len) {
            server_override = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--serve")) {
            serve_foreground = true;
        } else if (std.mem.eql(u8, args[i], "--no-clone")) {
            no_clone = true;
        } else if (args[i].len > 0 and args[i][0] != '-' and target_opt == null) {
            target_opt = args[i];
        }
    }
    const target = target_opt orelse
        return err.set(400, "usage: coact sesh join (<sesh-url-or-id> | --id <ID>) [--token <32-HEX>] [--dir DIR] [--server URL] [-- <cmd> [args...]]");

    const parsed_target = try parseSeshTarget(target, server_override, err);
    defer if (parsed_target.server) |s| rt.allocator.free(s);
    defer rt.allocator.free(parsed_target.sesh_id);

    const local_dir_arg = dir_opt orelse ".";
    if (!mkdirAll(local_dir_arg, 0o755)) return err.set(500, "Cannot create local sesh directory");
    var dir_buf: [4096:0]u8 = @splat(0);
    const dir_canon = canonicalDir(local_dir_arg, &dir_buf) orelse
        return err.set(500, "Cannot resolve local sesh directory");

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    var auth = try ensureAuth(&client, parsed_target.server orelse server_override, err);
    defer auth.deinit();

    const join_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/join", .{ auth.server, parsed_target.sesh_id }) catch return err.oom();
    defer rt.allocator.free(join_url);

    var req_body: std.Io.Writer.Allocating = .init(rt.allocator);
    defer req_body.deinit();
    std.json.Stringify.value(.{ .join_token = activity.LossyStr{ .s = join_token } }, .{}, &req_body.writer) catch return err.oom();

    var resp = try httpRequest(&client, .POST, join_url, auth.token, "application/json", &.{}, req_body.written(), err);
    defer resp.deinit();
    if (resp.status == 403) return err.set(403, "Invalid join token");
    if (resp.status == 404) return err.set(404, "Sesh not found");
    if (resp.status < 200 or resp.status >= 300) return err.set(resp.status, "Failed joining sesh");

    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, resp.body, .{}) catch
        return err.set(502, "Invalid /join response");
    defer parsed.deinit();
    if (parsed.value != .object) return err.set(502, "Invalid /join response");

    const sesh_url = jsonStringField(parsed.value.object, "sesh_url") orelse "";
    const remote_url = jsonStringField(parsed.value.object, "remote_url") orelse
        return err.set(502, "Server did not return remote_url");
    const base_commit_sha = jsonStringField(parsed.value.object, "base_commit_sha");
    const clone_url = jsonStringField(parsed.value.object, "clone_url");
    const provider_res = jsonStringField(parsed.value.object, "provider");
    const repo_res = jsonStringField(parsed.value.object, "repo");
    const branch_res = jsonStringField(parsed.value.object, "branch");

    // First-time join must be in an empty directory OR a clean git repo matching the remote base commit.
    try verifyFirstTimeJoinDir(dir_canon, parsed_target.sesh_id, base_commit_sha, err);

    // If joining a repo-backed lazy overlay sesh in an empty directory, auto-clone the base repo first!
    if (!no_clone and isDirectoryEmpty(dir_canon)) {
        if (clone_url) |cu| {
            if (base_commit_sha) |sha| {
                try autoCloneBaseRepo(dir_canon, cu, provider_res, repo_res, branch_res, sha, err);
            }
        }
    }

    if (parsed.value.object.get("files")) |files_val| {
        _ = try syncManifestFiles(&client, auth.server, auth.token, parsed_target.sesh_id, dir_canon, files_val, true, err);
    }

    // Write-cap regular files in the local working tree while attached to the sesh so non-coact editors cannot drift.
    setTreeWritable(dir_canon, false);
    saveSeshLink(dir_canon, auth.server, parsed_target.sesh_id, remote_url);

    // Directory-scoped default: link + sync + write-cap and return so `coact -p claude` auto-uses this sesh!
    if (cmd_start == null and !serve_foreground) {
        try stdoutJson(.{
            .ok = true,
            .sesh_id = activity.LossyStr{ .s = parsed_target.sesh_id },
            .sesh_url = activity.LossyStr{ .s = sesh_url },
            .remote_url = activity.LossyStr{ .s = remote_url },
            .dir = activity.LossyStr{ .s = dir_canon },
            .write_capped = true,
        }, err);
        return 0;
    }
    defer setTreeWritable(dir_canon, true);

    // Create a private temp dir for the local remote bridge Unix socket (canonicalized so /tmp symlink passes account_safe).
    const tmp_base = envSlice("TMPDIR") orelse "/tmp";
    var sock_dir_buf: [512:0]u8 = @splat(0);
    _ = rt.bufPrintZ(&sock_dir_buf, "{s}/coact-sesh-XXXXXX", .{trimSlash(tmp_base)}) catch return err.oom();
    if (c.mkdtemp(&sock_dir_buf) == null) return err.set(500, "Cannot create temporary socket directory");
    const raw_sock_dir = std.mem.sliceTo(&sock_dir_buf, 0);
    defer _ = c.rmdir(&sock_dir_buf);

    var sock_dir_canon_buf: [4096:0]u8 = @splat(0);
    const sock_dir = canonicalDir(raw_sock_dir, &sock_dir_canon_buf) orelse raw_sock_dir;

    var sock_buf: [256:0]u8 = @splat(0);
    const sock_z = rt.bufPrintZ(&sock_buf, "{s}/b.sock", .{sock_dir}) catch return err.oom();

    const auth_header = std.fmt.allocPrint(rt.allocator, "Bearer {s}", .{auth.token}) catch return err.oom();
    defer rt.allocator.free(auth_header);

    var ctrl_write: c_int = -1;
    const bridge_pid = try startRemoteBridge(dir_canon, sock_z, remote_url, auth_header, &ctrl_write, err);
    defer stopRemoteBridge(ctrl_write, bridge_pid);

    if (cmd_start) |cs| {
        var self_buf: [4096:0]u8 = @splat(0);
        _ = run.selfPath(&self_buf, self_argv0);

        const sub = c.fork();
        if (sub < 0) return err.set(500, "Cannot fork command");
        if (sub == 0) {
            _ = c.close(ctrl_write);
            _ = signal(c.SIGINT, sig_dfl);
            _ = signal(c.SIGTERM, sig_dfl);
            var chdir_z: [4096:0]u8 = @splat(0);
            rt.copyStrZ(&chdir_z, dir_canon);
            if (c.chdir(&chdir_z) != 0) c._exit(126);

            _ = c.setenv("ALOCK_SOCKET", sock_z.ptr, 1);
            _ = c.setenv("ALOCK_BIN", &self_buf, 1);
            _ = c.setenv("COACT_BIN", &self_buf, 1);
            var id_z: [16:0]u8 = @splat(0);
            rt.copyStrZ(&id_z, parsed_target.sesh_id);
            _ = c.setenv("COACT_SESH_ID", &id_z, 1);
            var url_z: [512:0]u8 = @splat(0);
            rt.copyStrZ(&url_z, sesh_url);
            _ = c.setenv("COACT_SESH_URL", &url_z, 1);

            const count = args.len - cs;
            const exec_argv = rt.allocator.alloc(?[*:0]u8, count + 1) catch c._exit(1);
            for (0..count) |k| {
                const dup = rt.allocator.dupeSentinel(u8, args[cs + k], 0) catch c._exit(1);
                exec_argv[k] = dup.ptr;
            }
            exec_argv[count] = null;
            _ = c.execvp(exec_argv[0].?, @ptrCast(exec_argv.ptr));
            c._exit(127);
        }

        child_pid = sub;
        _ = signal(c.SIGINT, sig_ign);
        _ = signal(c.SIGTERM, handleStopSignal);
        var st: c_int = 0;
        while (true) {
            const r = c.waitpid(sub, &st, 0);
            if (r == sub) break;
            if (r < 0 and rt.errnoVal() == c.EINTR) continue;
            break;
        }
        child_pid = 0;
        if ((st & 0x7f) == 0) return (st >> 8) & 0xff;
        return 128 + (st & 0x7f);
    }

    try stdoutJson(.{
        .ok = true,
        .sesh_id = activity.LossyStr{ .s = parsed_target.sesh_id },
        .sesh_url = activity.LossyStr{ .s = sesh_url },
        .remote_url = activity.LossyStr{ .s = remote_url },
        .dir = activity.LossyStr{ .s = dir_canon },
        .socket = activity.LossyStr{ .s = sock_z },
    }, err);

    interrupted.store(false, .release);
    _ = signal(c.SIGINT, handleStopSignal);
    _ = signal(c.SIGTERM, handleStopSignal);
    while (!interrupted.load(.acquire)) {
        var st: c_int = 0;
        if (c.waitpid(bridge_pid, &st, c.WNOHANG) == bridge_pid) break;
        const ts: c.timespec = .{ .tv_sec = 0, .tv_nsec = 100_000_000 };
        _ = c.nanosleep(&ts, null);
    }
    return 0;
}

fn cmdSeshSync(args: []const []const u8, err: *Err) Fail!void {
    var dir_arg: []const u8 = ".";
    var server_override: ?[]const u8 = null;

    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            dir_arg = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--server") and i + 1 < args.len) {
            server_override = args[i + 1];
            i += 1;
        }
    }

    var dir_buf: [4096:0]u8 = @splat(0);
    const dir_canon = canonicalDir(dir_arg, &dir_buf) orelse
        return err.set(400, "Target directory does not exist");

    var link = findEnclosingSesh(dir_canon) orelse
        return err.set(400, "Directory is not linked to a sesh (run `coact sesh new` or `coact sesh join` first)");
    defer link.deinit();

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    var auth = try ensureAuth(&client, server_override orelse link.server, err);
    defer auth.deinit();

    const man_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/manifest", .{ auth.server, link.sesh_id }) catch return err.oom();
    defer rt.allocator.free(man_url);
    var resp = try httpRequest(&client, .GET, man_url, auth.token, null, &.{}, null, err);
    defer resp.deinit();
    if (resp.status < 200 or resp.status >= 300) return err.set(resp.status, "Failed fetching sesh manifest");

    var parsed = std.json.parseFromSlice(std.json.Value, rt.allocator, resp.body, .{}) catch
        return err.set(502, "Invalid manifest response");
    defer parsed.deinit();
    if (parsed.value != .object) return err.set(502, "Invalid manifest response");

    if (jsonStringField(parsed.value.object, "base_commit_sha")) |base_sha| {
        fastForwardLocalRepo(link.dir, base_sha);
    }
    const files_val = parsed.value.object.get("files") orelse std.json.Value{ .null = {} };
    const counts = try syncManifestFiles(&client, auth.server, auth.token, link.sesh_id, link.dir, files_val, true, err);

    try stdoutJson(.{
        .ok = true,
        .sesh_id = activity.LossyStr{ .s = link.sesh_id },
        .synced = counts.synced,
        .total = counts.total,
    }, err);
}

fn loadSeshLink(dir_canon: []const u8, err: *Err) Fail!struct { server: []u8, sesh_id: []u8 } {
    const link = findEnclosingSesh(dir_canon) orelse
        return err.set(400, "Directory is not linked to a sesh (run `coact sesh new` or `coact sesh join` first)");
    rt.allocator.free(link.dir);
    rt.allocator.free(link.remote_url);
    return .{ .server = link.server, .sesh_id = link.sesh_id };
}

fn runLocalGit(dir_canon: []const u8, git_args: []const []const u8) c_int {
    const pid = c.fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        var dir_z: [4096:0]u8 = @splat(0);
        rt.copyStrZ(&dir_z, dir_canon);
        if (c.chdir(&dir_z) != 0) c._exit(126);
        const exec_argv = rt.allocator.alloc(?[*:0]u8, git_args.len + 2) catch c._exit(1);
        var git_cmd = "git".*;
        exec_argv[0] = @ptrCast(&git_cmd);
        for (git_args, 0..) |a, k| {
            const dup = rt.allocator.dupeSentinel(u8, a, 0) catch c._exit(1);
            exec_argv[k + 1] = dup.ptr;
        }
        exec_argv[git_args.len + 1] = null;
        _ = c.execvp(exec_argv[0].?, @ptrCast(exec_argv.ptr));
        c._exit(127);
    }
    var st: c_int = 0;
    while (true) {
        const r = c.waitpid(pid, &st, 0);
        if (r == pid or (r < 0 and rt.errnoVal() != c.EINTR)) break;
    }
    if ((st & 0x7f) == 0) return (st >> 8) & 0xff;
    return 128 + (st & 0x7f);
}

fn cmdSeshGit(args: []const []const u8, sub_idx: usize, preset_id: ?[]const u8, err: *Err) Fail!c_int {
    var dir_arg: []const u8 = ".";
    var server_override: ?[]const u8 = null;
    var id_opt: ?[]const u8 = preset_id;

    // Parse optional coact flags before the git subcommand (--dir, --server, --id)
    var g_idx: usize = sub_idx + 1;
    while (g_idx < args.len) : (g_idx += 1) {
        if (std.mem.eql(u8, args[g_idx], "--dir") and g_idx + 1 < args.len) {
            dir_arg = args[g_idx + 1];
            g_idx += 1;
        } else if (std.mem.eql(u8, args[g_idx], "--server") and g_idx + 1 < args.len) {
            server_override = args[g_idx + 1];
            g_idx += 1;
        } else if (std.mem.eql(u8, args[g_idx], "--id") and g_idx + 1 < args.len) {
            id_opt = args[g_idx + 1];
            g_idx += 1;
        } else {
            break;
        }
    }
    if (g_idx >= args.len) {
        return err.set(400, "usage: coact sesh [--id <ID>] git <commit -m MSG | status | log | diff | ...>");
    }

    const git_sub = args[g_idx];
    const git_rest = args[g_idx..];

    var dir_buf: [4096:0]u8 = @splat(0);
    const dir_canon = canonicalDir(dir_arg, &dir_buf) orelse
        return err.set(400, "Target directory does not exist");

    // Resolve sesh ID + server from --id or local linked sesh directory
    var owned_srv: ?[]u8 = null;
    defer if (owned_srv) |x| rt.allocator.free(x);
    var owned_id: ?[]u8 = null;
    defer if (owned_id) |x| rt.allocator.free(x);

    const sesh_id: []const u8 = if (id_opt) |id| blk: {
        if (!isValidSeshId(id)) return err.set(400, "Invalid --id (expected [0-9A-F]{8})");
        break :blk id;
    } else blk: {
        const link = try loadSeshLink(dir_canon, err);
        owned_srv = link.server;
        owned_id = link.sesh_id;
        break :blk link.sesh_id;
    };

    // 1. `coact sesh [--id ID] git commit -m "<msg>"` -> commits dirty overlay on server & flushes to 0 bytes
    if (std.mem.eql(u8, git_sub, "commit")) {
        var message_opt: ?[]const u8 = null;
        var k: usize = 1;
        while (k < git_rest.len) : (k += 1) {
            if ((std.mem.eql(u8, git_rest[k], "-m") or std.mem.eql(u8, git_rest[k], "-am") or std.mem.eql(u8, git_rest[k], "--message")) and k + 1 < git_rest.len) {
                message_opt = git_rest[k + 1];
                k += 1;
            }
        }
        const message = message_opt orelse
            return err.set(400, "usage: coact sesh [--id <ID>] git commit -m <message>");

        var tio = std.Io.Threaded.init(rt.allocator, .{});
        defer tio.deinit();
        var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
        defer client.deinit();

        var auth = try ensureAuth(&client, server_override orelse owned_srv, err);
        defer auth.deinit();

        const commit_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/commit", .{ auth.server, sesh_id }) catch return err.oom();
        defer rt.allocator.free(commit_url);
        var body: std.Io.Writer.Allocating = .init(rt.allocator);
        defer body.deinit();
        std.json.Stringify.value(.{ .message = activity.LossyStr{ .s = message } }, .{}, &body.writer) catch return err.oom();

        var resp = try httpRequest(&client, .POST, commit_url, auth.token, "application/json", &.{}, body.written(), err);
        defer resp.deinit();
        if (resp.status < 200 or resp.status >= 300) {
            return err.set(resp.status, "Failed committing sesh overlay");
        }
        // Best-effort fast-forward local .git HEAD to the newly committed SHA so local clone stays in sync.
        if (std.json.parseFromSlice(std.json.Value, rt.allocator, resp.body, .{})) |c_parsed| {
            defer c_parsed.deinit();
            if (c_parsed.value == .object) {
                if (c_parsed.value.object.get("committed")) |cv| {
                    if (cv == .bool and cv.bool) {
                        if (jsonStringField(c_parsed.value.object, "commit_sha")) |new_sha| {
                            fastForwardLocalRepo(dir_canon, new_sha);
                        }
                    }
                }
            }
        } else |_| {}
        stdoutLine(resp.body);
        return 0;
    }

    // 2. `coact sesh [--id ID] git status` -> returns server overlay status (dirty files, base SHA, bytes used)
    if (std.mem.eql(u8, git_sub, "status")) {
        var tio = std.Io.Threaded.init(rt.allocator, .{});
        defer tio.deinit();
        var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
        defer client.deinit();

        var auth = try ensureAuth(&client, server_override orelse owned_srv, err);
        defer auth.deinit();

        const man_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/manifest", .{ auth.server, sesh_id }) catch return err.oom();
        defer rt.allocator.free(man_url);
        var resp = try httpRequest(&client, .GET, man_url, auth.token, null, &.{}, null, err);
        defer resp.deinit();
        if (resp.status < 200 or resp.status >= 300) return err.set(resp.status, "Failed fetching sesh status");
        stdoutLine(resp.body);
        return 0;
    }

    // 3. Read-only git commands run directly against the local clone
    if (std.mem.eql(u8, git_sub, "log") or std.mem.eql(u8, git_sub, "diff") or
        std.mem.eql(u8, git_sub, "show") or std.mem.eql(u8, git_sub, "blame") or
        std.mem.eql(u8, git_sub, "rev-parse") or std.mem.eql(u8, git_sub, "branch"))
    {
        return runLocalGit(dir_canon, git_rest);
    }

    return err.set(400, "Unsupported sesh git subcommand (supported: commit -m, status, log, diff, show, blame, branch)");
}

fn cmdSeshLeave(args: []const []const u8, err: *Err) Fail!void {
    var dir_arg: []const u8 = ".";
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            dir_arg = args[i + 1];
            i += 1;
        }
    }
    var dir_buf: [4096:0]u8 = @splat(0);
    const dir_canon = canonicalDir(dir_arg, &dir_buf) orelse
        return err.set(400, "Target directory does not exist");

    var owned_root: ?[]u8 = null;
    defer if (owned_root) |x| rt.allocator.free(x);
    const sesh_root: []const u8 = if (findEnclosingSesh(dir_canon)) |link| blk: {
        rt.allocator.free(link.server);
        rt.allocator.free(link.sesh_id);
        rt.allocator.free(link.remote_url);
        owned_root = link.dir;
        break :blk link.dir;
    } else dir_canon;

    setTreeWritable(sesh_root, true);
    var link_buf: [4096]u8 = undefined;
    if (seshLinkPath(sesh_root, &link_buf)) |lp| {
        var lp_z: [4096:0]u8 = @splat(0);
        if (lp.len < lp_z.len) {
            @memcpy(lp_z[0..lp.len], lp);
            _ = c.unlink(&lp_z);
        }
    }
    try stdoutJson(.{ .ok = true, .dir = activity.LossyStr{ .s = sesh_root }, .writable_restored = true }, err);
}

fn cmdSeshInvite(args: []const []const u8, sub_idx: usize, preset_id: ?[]const u8, err: *Err) Fail!void {
    var id_opt: ?[]const u8 = preset_id;
    var spec_opt: ?[]const u8 = null;
    var dir_arg: []const u8 = ".";
    var server_override: ?[]const u8 = null;

    var i: usize = sub_idx + 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--id") and i + 1 < args.len) {
            id_opt = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--dir") and i + 1 < args.len) {
            dir_arg = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--server") and i + 1 < args.len) {
            server_override = args[i + 1];
            i += 1;
        } else if (args[i].len > 0 and args[i][0] != '-') {
            spec_opt = args[i];
        }
    }

    const spec = spec_opt orelse
        return err.set(400, "usage: coact sesh [--id <ID>] invite <@vanity|user:name|github:user|gitlab:user|nest:user>");
    var prov: []const u8 = "user";
    var uname: []const u8 = spec;
    if (std.mem.indexOfScalar(u8, spec, ':')) |colon| {
        prov = spec[0..colon];
        uname = spec[colon + 1 ..];
    }
    if (uname.len > 0 and uname[0] == '@') uname = uname[1..];
    const valid_kind = std.mem.eql(u8, prov, "user") or
        std.mem.eql(u8, prov, "github") or
        std.mem.eql(u8, prov, "gitlab") or
        std.mem.eql(u8, prov, "nest");
    if (!valid_kind or uname.len == 0) {
        return err.set(400, "Expected @vanity, user:<name>, github:<user>, gitlab:<user>, or nest:<user>");
    }

    var owned_id: ?[]u8 = null;
    defer if (owned_id) |x| rt.allocator.free(x);
    var owned_srv: ?[]u8 = null;
    defer if (owned_srv) |x| rt.allocator.free(x);

    const sesh_id: []const u8 = if (id_opt) |id| blk: {
        if (!isValidSeshId(id)) return err.set(400, "Invalid --id (expected [0-9A-F]{8})");
        break :blk id;
    } else blk: {
        var dir_buf: [4096:0]u8 = @splat(0);
        const dir_canon = canonicalDir(dir_arg, &dir_buf) orelse
            return err.set(400, "Provide --id <ID> or run inside a linked sesh directory");
        const link = try loadSeshLink(dir_canon, err);
        owned_srv = link.server;
        owned_id = link.sesh_id;
        break :blk link.sesh_id;
    };

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    var auth = try ensureAuth(&client, server_override orelse owned_srv, err);
    defer auth.deinit();

    const inv_url = std.fmt.allocPrint(rt.allocator, "{s}/sesh/{s}/invite", .{ auth.server, sesh_id }) catch return err.oom();
    defer rt.allocator.free(inv_url);
    var body: std.Io.Writer.Allocating = .init(rt.allocator);
    defer body.deinit();
    std.json.Stringify.value(.{
        .provider = activity.LossyStr{ .s = prov },
        .username = activity.LossyStr{ .s = uname },
    }, .{}, &body.writer) catch return err.oom();

    var resp = try httpRequest(&client, .POST, inv_url, auth.token, "application/json", &.{}, body.written(), err);
    defer resp.deinit();
    if (resp.status < 200 or resp.status >= 300) {
        return err.set(resp.status, "Failed inviting user to sesh");
    }
    stdoutLine(resp.body);
}

fn seshUsage() void {
    writeErr(
        "usage:\n" ++
            "  coact connect     <github|gitlab> [--token TOKEN] [--server URL]\n" ++
            "  coact sesh new    [dir] [--repo github:owner/repo] [--branch NAME] [--private] [--server URL] [--exclude NAME]\n" ++
            "  coact sesh join   (<sesh-url-or-id> | --id <ID>) [--token <32-HEX>] [--dir DIR] [--server URL] [-- <cmd> [args...]]\n" ++
            "  coact sesh [--id <ID>] invite <github:user|gitlab:user> [--server URL]\n" ++
            "  coact sesh [--id <ID>] git <commit -m MSG | status | log | diff | ...>\n" ++
            "  coact sesh sync   [--dir DIR] [--server URL]\n" ++
            "  coact sesh leave  [--dir DIR]\n" ++
            "  coact billing     [--server URL]\n",
    );
}

pub fn cliSesh(argc: c_int, argv: [*c][*c]u8) c_int {
    const count: usize = if (argc > 0) @intCast(argc) else 0;
    const args = rt.allocator.alloc([]const u8, count) catch return 1;
    defer rt.allocator.free(args);
    for (0..count) |i| args[i] = rt.cstrSlice(argv[i]);

    if (args.len < 3) {
        seshUsage();
        return 2;
    }

    var err: Err = .{};
    defer err.deinit();

    // Support both `coact sesh <subcmd> ...` and `coact sesh --id AAAAAAAA <subcmd> ...`
    var sub_idx: usize = 2;
    var preset_id: ?[]const u8 = null;
    if (std.mem.eql(u8, args[2], "--id") and args.len >= 5) {
        preset_id = args[3];
        sub_idx = 4;
    }

    const sub = args[sub_idx];
    if (std.mem.eql(u8, sub, "new") or std.mem.eql(u8, sub, "create")) {
        cmdSeshNew(args, &err) catch {
            stderrLine(err.message);
            return 1;
        };
        return 0;
    }
    if (std.mem.eql(u8, sub, "join")) {
        return cmdSeshJoin(args, sub_idx, preset_id, args[0], &err) catch {
            stderrLine(err.message);
            return 1;
        };
    }
    if (std.mem.eql(u8, sub, "invite")) {
        cmdSeshInvite(args, sub_idx, preset_id, &err) catch {
            stderrLine(err.message);
            return 1;
        };
        return 0;
    }
    if (std.mem.eql(u8, sub, "git")) {
        return cmdSeshGit(args, sub_idx, preset_id, &err) catch {
            stderrLine(err.message);
            return 1;
        };
    }
    if (std.mem.eql(u8, sub, "sync")) {
        cmdSeshSync(args, &err) catch {
            stderrLine(err.message);
            return 1;
        };
        return 0;
    }
    if (std.mem.eql(u8, sub, "leave")) {
        cmdSeshLeave(args, &err) catch {
            stderrLine(err.message);
            return 1;
        };
        return 0;
    }
    seshUsage();
    return 2;
}

pub fn cliConnect(argc: c_int, argv: [*c][*c]u8) c_int {
    const count: usize = if (argc > 0) @intCast(argc) else 0;
    const args = rt.allocator.alloc([]const u8, count) catch return 1;
    defer rt.allocator.free(args);
    for (0..count) |i| args[i] = rt.cstrSlice(argv[i]);

    var err: Err = .{};
    defer err.deinit();
    cmdConnect(args, &err) catch {
        stderrLine(err.message);
        return 1;
    };
    return 0;
}

pub fn cliBilling(argc: c_int, argv: [*c][*c]u8) c_int {
    const count: usize = if (argc > 0) @intCast(argc) else 0;
    const args = rt.allocator.alloc([]const u8, count) catch return 1;
    defer rt.allocator.free(args);
    for (0..count) |i| args[i] = rt.cstrSlice(argv[i]);

    var err: Err = .{};
    defer err.deinit();
    cmdBilling(args, &err) catch {
        stderrLine(err.message);
        return 1;
    };
    return 0;
}

fn openBrowserUrl(url: []const u8) void {
    if (envSlice("COACT_NO_BROWSER") != null) return;
    const pid = c.fork();
    if (pid != 0) return;
    const devnull = c.open("/dev/null", c.O_RDWR);
    if (devnull >= 0) {
        _ = c.dup2(devnull, c.STDOUT_FILENO);
        _ = c.dup2(devnull, c.STDERR_FILENO);
        _ = c.close(devnull);
    }
    const url_z = rt.allocator.dupeSentinel(u8, url, 0) catch c._exit(1);
    var cmd_macos = "open".*;
    var argv_buf = [_]?[*:0]u8{ @ptrCast(&cmd_macos), url_z.ptr, null };
    _ = c.execvp(argv_buf[0].?, @ptrCast(&argv_buf));
    c._exit(0);
}

fn cmdLogin(args: []const []const u8, err: *Err) Fail!void {
    if (args.len > 2) return err.set(400, "usage: coact login");
    const server = trimSlash(envSlice("COACT_SERVER") orelse "https://coact.ing");

    var tio = std.Io.Threaded.init(rt.allocator, .{});
    defer tio.deinit();
    var client: std.http.Client = .{ .allocator = rt.allocator, .io = tio.io() };
    defer client.deinit();

    const start_url = std.fmt.allocPrint(rt.allocator, "{s}/auth/cli/start", .{server}) catch return err.oom();
    defer rt.allocator.free(start_url);
    var start_resp = try httpRequest(&client, .POST, start_url, null, "application/json", &.{}, "{}", err);
    defer start_resp.deinit();
    if (start_resp.status < 200 or start_resp.status >= 300) {
        return err.set(start_resp.status, "Failed starting CLI login");
    }

    var sp = std.json.parseFromSlice(std.json.Value, rt.allocator, start_resp.body, .{}) catch
        return err.set(502, "Invalid /auth/cli/start response");
    defer sp.deinit();
    if (sp.value != .object) return err.set(502, "Invalid /auth/cli/start response");

    const code = jsonStringField(sp.value.object, "code") orelse return err.set(502, "Missing login code");
    const approve_url = jsonStringField(sp.value.object, "approve_url") orelse return err.set(502, "Missing approve_url");

    var hint: [512]u8 = undefined;
    if (std.fmt.bufPrint(&hint, "coact: open in browser to approve login: {s}\n", .{approve_url})) |m|
        writeErr(m)
    else |_| {}
    openBrowserUrl(approve_url);

    const poll_url = std.fmt.allocPrint(rt.allocator, "{s}/auth/cli/poll?code={s}", .{ server, code }) catch return err.oom();
    defer rt.allocator.free(poll_url);

    var attempts: usize = 0;
    while (attempts < 300) : (attempts += 1) {
        var pr = try httpRequest(&client, .GET, poll_url, null, null, &.{}, null, err);
        defer pr.deinit();
        if (pr.status == 404) return err.set(408, "CLI login code expired");
        if (pr.status >= 200 and pr.status < 300) {
            if (std.json.parseFromSlice(std.json.Value, rt.allocator, pr.body, .{})) |pp| {
                defer pp.deinit();
                if (pp.value == .object) {
                    const status = jsonStringField(pp.value.object, "status") orelse "pending";
                    if (std.mem.eql(u8, status, "approved")) {
                        const api_token = jsonStringField(pp.value.object, "api_token") orelse
                            return err.set(502, "Missing api_token in approval");
                        const user_id = jsonStringField(pp.value.object, "user_id") orelse "";
                        const deposit_addr = jsonStringField(pp.value.object, "deposit_address") orelse "";

                        var cfg_buf: [4096]u8 = undefined;
                        if (configFilePath(&cfg_buf)) |p| {
                            var out: std.Io.Writer.Allocating = .init(rt.allocator);
                            defer out.deinit();
                            std.json.Stringify.value(.{
                                .server = activity.LossyStr{ .s = server },
                                .token = activity.LossyStr{ .s = api_token },
                                .user_id = activity.LossyStr{ .s = user_id },
                                .deposit_address = activity.LossyStr{ .s = deposit_addr },
                            }, .{}, &out.writer) catch {};
                            _ = writeFileMode(p, out.written(), 0o600);
                        }
                        try stdoutJson(.{
                            .ok = true,
                            .server = activity.LossyStr{ .s = server },
                            .user_id = activity.LossyStr{ .s = user_id },
                            .deposit_address = if (deposit_addr.len > 0) activity.LossyStr{ .s = deposit_addr } else null,
                        }, err);
                        return;
                    }
                }
            } else |_| {}
        }
        const ts: c.timespec = .{ .tv_sec = 1, .tv_nsec = 0 };
        _ = c.nanosleep(&ts, null);
    }
    return err.set(408, "Timed out waiting for browser login approval");
}

pub fn cliLogin(argc: c_int, argv: [*c][*c]u8) c_int {
    const count: usize = if (argc > 0) @intCast(argc) else 0;
    const args = rt.allocator.alloc([]const u8, count) catch return 1;
    defer rt.allocator.free(args);
    for (0..count) |i| args[i] = rt.cstrSlice(argv[i]);

    var err: Err = .{};
    defer err.deinit();
    cmdLogin(args, &err) catch {
        stderrLine(err.message);
        return 1;
    };
    return 0;
}
