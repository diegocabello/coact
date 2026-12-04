//! Human-owned syntax checker configuration and bounded subprocess runner.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const config = @import("config.zig");
const account_io = @import("account_io.zig");

/// Returns 1 if a checker command was written to `command`, 0 if none configured, -1 on error.
fn findCommand(target: [*:0]const u8, command: *[8192]u8) c_int {
    command.* = @splat(0);
    const target_slice = std.mem.span(target);
    const name = if (std.mem.lastIndexOfScalar(u8, target_slice, '/')) |idx| target_slice[idx + 1 ..] else target_slice;
    const ext = if (std.mem.lastIndexOfScalar(u8, name, '.')) |idx| name[idx..] else name;

    var config_path_buf: [4096]u8 = undefined;
    const xdg: ?[*:0]const u8 = c.getenv("XDG_CONFIG_HOME");
    const home: ?[*:0]const u8 = c.getenv("HOME");
    const config_path: [:0]const u8 = if (xdg != null and xdg.?[0] != 0)
        rt.bufPrintZ(&config_path_buf, "{s}/alock/syntax.tsv", .{std.mem.span(xdg.?)}) catch return -1
    else if (home != null)
        rt.bufPrintZ(&config_path_buf, "{s}/.config/alock/syntax.tsv", .{std.mem.span(home.?)}) catch return -1
    else
        return -1;

    const config_fd = c.open(config_path.ptr, c.O_RDONLY | c.O_NOFOLLOW);
    if (config_fd < 0) return if (rt.errnoVal() == c.ENOENT) 0 else -1;

    var st: c.struct_stat = undefined;
    if (c.fstat(config_fd, &st) != 0 or (st.st_mode & c.S_IFMT) != c.S_IFREG or
        st.st_uid != c.getuid() or (st.st_mode & 0o022) != 0)
    {
        _ = c.close(config_fd);
        return -1;
    }

    const in = @as(?*c.FILE, c.fdopen(config_fd, "r")) orelse {
        _ = c.close(config_fd);
        return -1;
    };
    var line_buf: [8192]u8 = undefined;
    var valid = true;
    while (c.fgets(&line_buf, @intCast(line_buf.len), in) != null) {
        const raw = std.mem.sliceTo(&line_buf, 0);
        if (std.mem.indexOfScalar(u8, raw, '\n') == null and c.feof(in) == 0) {
            valid = false;
            break;
        }
        const line = raw[0 .. std.mem.indexOfAny(u8, raw, "\r\n") orelse raw.len];
        if (line.len == 0 or line[0] == '#') continue;
        const tab_idx = std.mem.indexOfScalar(u8, line, '\t') orelse {
            valid = false;
            break;
        };
        const cmd_part = line[tab_idx + 1 ..];
        if (cmd_part.len == 0) {
            valid = false;
            break;
        }
        if (std.mem.eql(u8, ext, line[0..tab_idx])) {
            if (command[0] != 0) {
                valid = false;
                break;
            }
            rt.copyStrZ(command, cmd_part);
        }
    }
    if (c.ferror(in) != 0) valid = false;
    _ = c.fclose(in);
    if (!valid) return -1;
    return if (command[0] != 0) 1 else 0;
}

fn runCommand(command: *[8192]u8, proposal: [:0]const u8, target: [*:0]const u8) c_int {
    defer _ = c.unlink(proposal.ptr);
    const child = c.fork();
    if (child == 0) {
        _ = c.setpgid(0, 0);
        const nullfd = c.open("/dev/null", c.O_RDWR);
        if (nullfd >= 0) {
            _ = c.dup2(nullfd, c.STDIN_FILENO);
            _ = c.dup2(nullfd, c.STDOUT_FILENO);
            _ = c.dup2(nullfd, c.STDERR_FILENO);
        }
        const maxfd = c.sysconf(c._SC_OPEN_MAX);
        const limit: c_int = if (maxfd > std.math.maxInt(c_int)) std.math.maxInt(c_int) else if (maxfd < 0) 0 else @intCast(maxfd);
        var fd_i: c_int = 3;
        while (fd_i < limit) : (fd_i += 1) _ = c.close(fd_i);
        var argv = [_:null]?[*:0]u8{
            @constCast("sh"), @constCast("-c"), @ptrCast(command), @constCast("alock-syntax"),
            @constCast(proposal.ptr), @constCast(target), null,
        };
        _ = c.execv("/bin/sh", @ptrCast(&argv));
        c._exit(127);
    }
    if (child < 0) return -1;
    _ = c.setpgid(child, child);
    var status: c_int = 0;
    const deadline = rt.nowMs() + 10000;
    while (true) {
        const done = c.waitpid(child, &status, c.WNOHANG);
        if (done == child) return if ((status & 0x7f) == 0 and ((status >> 8) & 0xff) == 0) 1 else 0;
        if (done < 0 and rt.errnoVal() != c.EINTR) return -1;
        if (rt.nowMs() >= deadline) {
            _ = c.kill(-child, c.SIGKILL);
            while (c.waitpid(child, &status, 0) < 0 and rt.errnoVal() == c.EINTR) {}
            return 0;
        }
        const pause = c.struct_timespec{ .tv_sec = 0, .tv_nsec = 10_000_000 };
        _ = c.nanosleep(&pause, null);
    }
}

/// Human-owned configuration: extension TAB shell command, one per line.
/// Commands receive proposal as $1 and original path as $2. Paths are never
/// interpolated into shell code. There is no automatic checker discovery.
/// Returns 1 (passes or no configured checker), 0 (rejected), or -1 (checker/config I/O error).
pub export fn syntax_check(target: [*:0]const u8, content: ?*const anyopaque, size: usize) c_int {
    var command: [8192]u8 = undefined;
    const found = findCommand(target, &command);
    if (found <= 0) return if (found == 0) 1 else -1;

    var proposal_buf: [4096]u8 = undefined;
    const proposal = rt.bufPrintZ(&proposal_buf, "{s}/syntax-XXXXXX", .{config.alock_sock_dir}) catch return -1;
    const fd = c.mkstemp(proposal.ptr);
    if (fd < 0) return -1;

    if (size > 0) {
        const bytes: [*]const u8 = @ptrCast(content orelse {
            _ = c.close(fd);
            _ = c.unlink(proposal.ptr);
            return -1;
        });
        if (!account_io.writeAllFd(fd, bytes[0..size])) {
            _ = c.close(fd);
            _ = c.unlink(proposal.ptr);
            return -1;
        }
    }
    _ = c.close(fd);
    return runCommand(&command, proposal, target);
}

/// Low-memory syntax check directly from a file on disk via a CoW temp clone.
pub fn syntaxCheckFile(target: [*:0]const u8, src_path: [*:0]const u8) c_int {
    var command: [8192]u8 = undefined;
    const found = findCommand(target, &command);
    if (found <= 0) return if (found == 0) 1 else -1;

    var proposal_buf: [4096]u8 = undefined;
    const proposal = rt.bufPrintZ(&proposal_buf, "{s}/syntax-XXXXXX", .{config.alock_sock_dir}) catch return -1;
    const fd = c.mkstemp(proposal.ptr);
    if (fd < 0) return -1;
    _ = c.close(fd);
    if (c.unlink(proposal.ptr) != 0) return -1;
    if (!account_io.cloneOrCopyNew(src_path, proposal.ptr)) return -1;
    return runCommand(&command, proposal, target);
}
