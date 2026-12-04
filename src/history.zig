//! Durable edit history journal and NAB archive replay/recovery.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const io = @import("account_io.zig");

const path_max: usize = c.PATH_MAX;
const ascii_ws = " \t\r\n\x0b\x0c";

fn setError(err_buf: [*c]u8, err_size: usize, msg: []const u8) void {
    if (err_buf == null or err_size == 0) return;
    rt.copyStrZ(err_buf[0..err_size], msg);
}

fn readSmallFd(fd: c_int, buf: []u8) isize {
    var total: usize = 0;
    while (total < buf.len) {
        const n = c.read(fd, buf.ptr + total, buf.len - total);
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n < 0) return -1;
        if (n == 0) break;
        total += @intCast(n);
    }
    return @intCast(total);
}

pub export fn history_author_valid(author: [*c]const u8) c_int {
    const s = rt.cstrSlice(author);
    if (s.len == 0 or s.len > 32) return 0;
    var nonspace = false;
    for (s) |b| {
        if (b < 32 or b == 127) return 0;
        if (!std.ascii.isWhitespace(b)) nonspace = true;
    }
    return @intFromBool(nonspace);
}

pub export fn history_enabled(err_buf: [*c]u8, size: usize) c_int {
    var base: [path_max]u8 = undefined;
    var file: [path_max]u8 = undefined;

    const xdg = rt.cstrSlice(c.getenv("XDG_CONFIG_HOME"));
    const home_ptr = c.getenv("HOME");
    if (xdg.len > 0) {
        rt.copyStrZ(&base, xdg);
    } else if (home_ptr != null) {
        const home = rt.cstrSlice(home_ptr);
        _ = rt.bufPrintZ(&base, "{s}/.config", .{home}) catch rt.copyStrZ(&base, home);
    } else {
        setError(err_buf, size, "Cannot locate alock.toml: HOME is unset");
        return -1;
    }

    const file_z = rt.bufPrintZ(&file, "{s}/alock.toml", .{std.mem.sliceTo(&base, 0)}) catch return -1;
    const f = c.fopen(file_z.ptr, "r") orelse {
        if (rt.errnoVal() == c.ENOENT) return 0;
        var msg_buf: [path_max + 64]u8 = undefined;
        setError(err_buf, size, std.fmt.bufPrint(&msg_buf, "Cannot read {s}", .{file_z}) catch "Cannot read alock.toml");
        return -1;
    };
    defer _ = c.fclose(f);

    var line_buf: [4096]u8 = undefined;
    var enabled = false;
    var seen: usize = 0;
    var section = false;
    var valid = true;

    while (c.fgets(&line_buf, line_buf.len, f) != null) {
        const raw = std.mem.sliceTo(&line_buf, 0);
        if (std.mem.indexOfScalar(u8, raw, '\n') == null and c.feof(f) == 0) {
            valid = false;
            break;
        }
        const no_comment = if (std.mem.indexOfScalar(u8, raw, '#')) |idx| raw[0..idx] else raw;
        const s = std.mem.trim(u8, no_comment, ascii_ws);
        if (s.len == 0) continue;
        if (s[0] == '[') {
            section = true;
            continue;
        }
        if (section) continue;
        const eq = std.mem.indexOfScalar(u8, s, '=') orelse {
            valid = false;
            break;
        };
        if (!std.mem.eql(u8, std.mem.trim(u8, s[0..eq], ascii_ws), "nab")) continue;
        const val = std.mem.trim(u8, s[eq + 1 ..], ascii_ws);
        const is_true = std.mem.eql(u8, val, "true");
        const is_false = std.mem.eql(u8, val, "false");
        if (seen != 0 or (!is_true and !is_false)) {
            valid = false;
            break;
        }
        seen += 1;
        enabled = is_true;
    }
    if (c.ferror(f) != 0) valid = false;

    if (!valid) {
        var msg_buf: [path_max + 128]u8 = undefined;
        setError(err_buf, size, std.fmt.bufPrint(&msg_buf, "Invalid {s}: nab must be a single TOML boolean", .{file_z}) catch
            "Invalid alock.toml: nab must be a single TOML boolean");
        return -1;
    }
    return @intFromBool(enabled);
}

fn putFile(file: [*:0]const u8, bytes: ?*const anyopaque, size_in: usize) c_int {
    const fd = c.open(file, c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_NOFOLLOW, @as(c_uint, 0o600));
    if (fd < 0) return -1;
    var failed = false;
    if (size_in > 0) {
        if (bytes) |base| {
            const slice: [*]const u8 = @ptrCast(base);
            if (!io.writeAllFd(fd, slice[0..size_in])) failed = true;
        } else failed = true;
    }
    if (c.fsync(fd) != 0) failed = true;
    if (c.close(fd) != 0) failed = true;
    return if (failed) -1 else 0;
}

fn syncDirectory(path: [*:0]const u8) c_int {
    const fd = c.open(path, c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW);
    if (fd < 0) return -1;
    const res = c.fsync(fd);
    _ = c.close(fd);
    return res;
}

fn ensurePrivateDir(name: [*:0]const u8) c_int {
    if (c.mkdir(name, 0o700) != 0 and rt.errnoVal() != c.EEXIST) return -1;
    var st: c.struct_stat = undefined;
    if (c.lstat(name, &st) != 0 or (st.st_mode & c.S_IFMT) != c.S_IFDIR or
        st.st_uid != c.getuid() or (st.st_mode & 0o77) != 0) return -1;
    return 0;
}

fn location(file: [*c]const u8, out: *[path_max]u8) c_int {
    if (file == null) return -1;
    var base: [path_max]u8 = undefined;
    var state: [path_max]u8 = undefined;
    var key: [65]u8 = undefined;

    const xdg = rt.cstrSlice(c.getenv("XDG_STATE_HOME"));
    const home_ptr = c.getenv("HOME");
    if (xdg.len > 0) {
        rt.copyStrZ(&base, xdg);
    } else if (home_ptr != null) {
        const home = rt.cstrSlice(home_ptr);
        _ = rt.bufPrintZ(&base, "{s}/.local/state", .{home}) catch rt.copyStrZ(&base, home);
    } else return -1;

    const base_len = std.mem.sliceTo(&base, 0).len;
    for (1..base_len) |idx| {
        if (base[idx] == '/') {
            base[idx] = 0;
            const r = c.mkdir(&base, 0o700);
            base[idx] = '/';
            if (r != 0 and rt.errnoVal() != c.EEXIST) return -1;
        }
    }
    if (c.mkdir(&base, 0o700) != 0 and rt.errnoVal() != c.EEXIST) return -1;

    const state_z = rt.bufPrintZ(&state, "{s}/alock", .{base[0..base_len]}) catch return -1;
    if (ensurePrivateDir(state_z.ptr) != 0) return -1;

    c.alock_nab_key(file, &key);
    const out_z = rt.bufPrintZ(out, "{s}/{s}", .{ state_z, std.mem.sliceTo(&key, 0) }) catch return -1;
    return ensurePrivateDir(out_z.ptr);
}

fn patch(source: [*:0]const u8, archive: [*:0]const u8) c_int {
    const fd = c.open(archive, c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_NOFOLLOW, @as(c_uint, 0o600));
    if (fd >= 0) {
        _ = c.close(fd);
    } else if (rt.errnoVal() != c.EEXIST) return -1;
    var arg0 = "nab".*;
    var arg1 = "patch".*;
    var argv = [_][*c]u8{ &arg0, &arg1, @constCast(source), @constCast(archive), null };
    return c.alock_nab_main(4, &argv);
}

fn archivePath(file: [*c]const u8, out: *[path_max]u8) c_int {
    const s = rt.cstrSlice(file);
    const slash = std.mem.lastIndexOfScalar(u8, s, '/') orelse return -1;
    if (slash + 1 >= s.len) return -1;
    _ = rt.bufPrintZ(out, "{s}/.{s}.nab", .{ s[0..slash], s[slash + 1 ..] }) catch return -1;
    return 0;
}

fn legacyArchive(archive: [*:0]const u8) bool {
    var magic: [4]u8 = undefined;
    const fd = c.open(archive, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) return false;
    defer _ = c.close(fd);
    return c.read(fd, &magic, magic.len) == magic.len and std.mem.eql(u8, &magic, "DTOB");
}

fn eventMetadata(dir: []const u8, name: []const u8, author: *[64]u8, batch: *[128]u8) c_int {
    var path: [path_max]u8 = undefined;
    const path_z = rt.bufPrintZ(&path, "{s}/{s}/meta", .{ dir, name }) catch return -1;
    const fd = c.open(path_z.ptr, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) return -1;
    defer _ = c.close(fd);
    var buf: [512]u8 = undefined;
    const n = readSmallFd(fd, &buf);
    if (n <= 0) return -1;
    var lines = std.mem.splitScalar(u8, buf[0..@intCast(n)], '\n');
    const a_line = std.mem.trim(u8, lines.next() orelse return -1, ascii_ws);
    _ = lines.next() orelse return -1; // operation line must exist
    const b_line = std.mem.trim(u8, lines.next() orelse "", ascii_ws);
    rt.copyStrZ(author, a_line);
    rt.copyStrZ(batch, b_line);
    return if (history_author_valid(author) != 0) 0 else -1;
}

fn sameSnapshot(dir: []const u8, left: []const u8, right: []const u8) bool {
    const parts = [_][]const u8{ "meta", "before", "after" };
    for (parts) |part| {
        var a: [path_max]u8 = undefined;
        var b: [path_max]u8 = undefined;
        const a_z = rt.bufPrintZ(&a, "{s}/{s}/{s}", .{ dir, left, part }) catch return false;
        const b_z = rt.bufPrintZ(&b, "{s}/{s}/{s}", .{ dir, right, part }) catch return false;
        const x = c.open(a_z.ptr, c.O_RDONLY | c.O_NOFOLLOW);
        const y = c.open(b_z.ptr, c.O_RDONLY | c.O_NOFOLLOW);
        defer if (x >= 0) {
            _ = c.close(x);
        };
        defer if (y >= 0) {
            _ = c.close(y);
        };
        if (x < 0 or y < 0) return false;
        var ab: [8192]u8 = undefined;
        var bb: [8192]u8 = undefined;
        while (true) {
            const an = readSmallFd(x, &ab);
            const bn = readSmallFd(y, &bb);
            if (an < 0 or bn < 0 or an != bn) return false;
            if (an == 0) break;
            if (!std.mem.eql(u8, ab[0..@intCast(an)], bb[0..@intCast(bn)])) return false;
        }
    }
    return true;
}

fn lessThanCStr(_: void, a: [:0]u8, b: [:0]u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Caller holds the per-history lock. Retry durable snapshots oldest-first.
fn replay(dir_z: [*:0]const u8, file: [*c]const u8) c_int {
    const dir = std.mem.span(dir_z);
    const listing = c.opendir(dir_z) orelse return -1;

    var entries: std.ArrayList([:0]u8) = .empty;
    defer {
        for (entries.items) |item| rt.allocator.free(item);
        entries.deinit(rt.allocator);
    }

    var failed = false;
    while (c.readdir(listing)) |entry| {
        const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
        if (std.mem.startsWith(u8, name, "pending-")) {
            const copy = rt.allocator.dupeSentinel(u8, name, 0) catch {
                failed = true;
                break;
            };
            entries.append(rt.allocator, copy) catch {
                rt.allocator.free(copy);
                failed = true;
                break;
            };
        }
    }
    _ = c.closedir(listing);
    if (failed) return -1;

    std.mem.sort([:0]u8, entries.items, {}, lessThanCStr);

    var i: usize = 0;
    while (i < entries.items.len and !failed) : (i += 1) {
        var author: [64]u8 = undefined;
        var batch: [128]u8 = undefined;
        var last = i;
        if (eventMetadata(dir, entries.items[i], &author, &batch) != 0) {
            failed = true;
            break;
        }
        const author_s = std.mem.sliceTo(&author, 0);
        const batch_s = std.mem.sliceTo(&batch, 0);

        while (last + 1 < entries.items.len) {
            var next_author: [64]u8 = undefined;
            var next_batch: [128]u8 = undefined;
            if (eventMetadata(dir, entries.items[last + 1], &next_author, &next_batch) != 0 or
                !std.mem.eql(u8, author_s, std.mem.sliceTo(&next_author, 0)) or
                !std.mem.eql(u8, batch_s, std.mem.sliceTo(&next_batch, 0))) break;
            if (batch_s.len == 0 and !sameSnapshot(dir, entries.items[i], entries.items[last + 1])) break;
            last += 1;
        }

        var before: [path_max]u8 = undefined;
        var after: [path_max]u8 = undefined;
        var archive: [path_max]u8 = undefined;
        const before_z = rt.bufPrintZ(&before, "{s}/{s}/before", .{ dir, entries.items[i] }) catch {
            failed = true;
            break;
        };
        const after_z = rt.bufPrintZ(&after, "{s}/{s}/after", .{ dir, entries.items[last] }) catch {
            failed = true;
            break;
        };
        if (archivePath(file, &archive) != 0) {
            failed = true;
            break;
        }

        const archive_z: [*:0]const u8 = @ptrCast(&archive);
        var st: c.struct_stat = undefined;
        var archive_exists = false;
        if (c.lstat(archive_z, &st) == 0) {
            if ((st.st_mode & c.S_IFMT) != c.S_IFREG or st.st_uid != c.getuid()) {
                failed = true;
                break;
            }
            archive_exists = st.st_size != 0;
            if (archive_exists and legacyArchive(archive_z)) {
                var legacy: [path_max]u8 = undefined;
                const legacy_z = rt.bufPrintZ(&legacy, "{s}.dtob", .{std.mem.span(archive_z)}) catch {
                    failed = true;
                    break;
                };
                if (c.access(legacy_z.ptr, c.F_OK) == 0 or c.rename(archive_z, legacy_z.ptr) != 0) {
                    failed = true;
                    break;
                }
                archive_exists = false;
            }
        } else if (rt.errnoVal() != c.ENOENT) {
            failed = true;
            break;
        }

        if (!archive_exists and patch(before_z.ptr, archive_z) != 0) failed = true;
        if (!failed and patch(after_z.ptr, archive_z) != 0) failed = true;
        if (!failed and !archive_exists) {
            var dir_path: [path_max]u8 = undefined;
            const archive_slice = std.mem.span(archive_z);
            rt.copyStrZ(&dir_path, archive_slice);
            if (std.mem.lastIndexOfScalar(u8, archive_slice, '/')) |slash| {
                dir_path[slash] = 0;
                if (syncDirectory(if (dir_path[0] != 0) @ptrCast(&dir_path) else "/") != 0) failed = true;
            }
        }

        for (i..last + 1) |k| {
            if (failed) break;
            var event: [path_max]u8 = undefined;
            var retired: [path_max]u8 = undefined;
            var meta: [path_max]u8 = undefined;
            var audit: [path_max]u8 = undefined;
            var item: [path_max]u8 = undefined;
            const suffix = entries.items[k][8..];
            const ev_z = rt.bufPrintZ(&event, "{s}/{s}", .{ dir, entries.items[k] }) catch {
                failed = true;
                break;
            };
            const ret_z = rt.bufPrintZ(&retired, "{s}/recorded-{s}", .{ dir, suffix }) catch {
                failed = true;
                break;
            };
            if (c.rename(ev_z.ptr, ret_z.ptr) != 0) {
                failed = true;
                break;
            }
            const meta_z = rt.bufPrintZ(&meta, "{s}/meta", .{ret_z}) catch {
                failed = true;
                break;
            };
            const audit_z = rt.bufPrintZ(&audit, "{s}/event-{s}", .{ dir, suffix }) catch {
                failed = true;
                break;
            };
            if (c.rename(meta_z.ptr, audit_z.ptr) != 0) {
                failed = true;
                break;
            }
            if (rt.bufPrintZ(&item, "{s}/before", .{ret_z})) |b_item| _ = c.unlink(b_item.ptr) else |_| {}
            if (rt.bufPrintZ(&item, "{s}/after", .{ret_z})) |a_item| _ = c.unlink(a_item.ptr) else |_| {}
            _ = c.rmdir(ret_z.ptr);
        }

        i = last;
        if (!failed and syncDirectory(dir_z) != 0) failed = true;
    }

    return if (failed) -1 else 0;
}

fn parseLeadingU64(slice: []const u8) ?u64 {
    var s = std.mem.trimStart(u8, slice, ascii_ws);
    if (s.len > 0 and s[0] == '+') s = s[1..];
    var end: usize = 0;
    while (end < s.len and std.ascii.isDigit(s[end])) : (end += 1) {}
    if (end == 0) return null;
    return std.fmt.parseInt(u64, s[0..end], 10) catch std.math.maxInt(u64);
}

fn nextSequence(dir_z: [*:0]const u8, next: *u64) c_int {
    const dir = std.mem.span(dir_z);
    var path: [path_max]u8 = undefined;
    var temp: [path_max]u8 = undefined;
    const path_z = rt.bufPrintZ(&path, "{s}/sequence", .{dir}) catch return -1;
    _ = rt.bufPrintZ(&temp, "{s}/.sequence-XXXXXX", .{dir}) catch return -1;

    var last: u64 = 0;
    const in_fd = c.open(path_z.ptr, c.O_RDONLY);
    if (in_fd >= 0) {
        var buf: [64]u8 = undefined;
        const n = readSmallFd(in_fd, &buf);
        _ = c.close(in_fd);
        if (n < 0) return -1;
        last = parseLeadingU64(buf[0..@intCast(n)]) orelse return -1;
    } else {
        if (rt.errnoVal() != c.ENOENT) return -1;
        const listing = c.opendir(dir_z) orelse return -1;
        defer _ = c.closedir(listing);
        while (c.readdir(listing)) |entry| {
            const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
            if (std.mem.indexOfScalar(u8, name, '-')) |dash| {
                if (parseLeadingU64(name[dash + 1 ..])) |value| last = @max(last, value);
            }
        }
    }

    if (last == std.math.maxInt(u64)) return -1;
    next.* = last + 1;

    const fd = c.mkstemp(&temp);
    if (fd < 0) return -1;
    var seq_buf: [32]u8 = undefined;
    const seq_str = std.fmt.bufPrint(&seq_buf, "{d}\n", .{next.*}) catch {
        _ = c.close(fd);
        _ = c.unlink(&temp);
        return -1;
    };
    const failed = !io.writeAllFd(fd, seq_str) or c.fsync(fd) != 0 or c.close(fd) != 0 or
        c.rename(&temp, path_z.ptr) != 0 or syncDirectory(dir_z) != 0;
    if (failed) _ = c.unlink(&temp);
    return if (failed) -1 else 0;
}

fn historyRecordImpl(
    turn: [*c]const u8,
    defer_flag: c_int,
    file: [*c]const u8,
    author: [*c]const u8,
    operation: [*c]const u8,
    before: ?*const anyopaque,
    before_size: usize,
    after: ?*const anyopaque,
    after_size: usize,
    err_buf: [*c]u8,
    error_size: usize,
    required: c_int,
) c_int {
    const enabled = if (required != 0) 1 else history_enabled(err_buf, error_size);
    if (enabled <= 0) return enabled;
    if (history_author_valid(author) == 0) {
        setError(err_buf, error_size, "--author is required (1-32 bytes, no control characters)");
        return -1;
    }

    var dir: [path_max]u8 = undefined;
    var lock_path: [path_max]u8 = undefined;
    var event: [path_max]u8 = undefined;
    var ready: [path_max]u8 = undefined;
    var item: [path_max]u8 = undefined;
    var meta: [256]u8 = undefined;
    var fd: c_int = -1;
    var failed = true;
    var durable = false;

    blk: {
        if (location(file, &dir) != 0) break :blk;
        const dir_z: [*:0]const u8 = @ptrCast(&dir);
        const dir_slice = std.mem.span(dir_z);

        const lock_z = rt.bufPrintZ(&lock_path, "{s}/lock", .{dir_slice}) catch break :blk;
        fd = c.open(lock_z.ptr, c.O_CREAT | c.O_RDWR | c.O_NOFOLLOW, @as(c_uint, 0o600));
        if (fd < 0 or c.flock(fd, c.LOCK_EX) != 0) break :blk;

        var sequence: u64 = 0;
        if (nextSequence(dir_z, &sequence) != 0) break :blk;

        _ = rt.bufPrintZ(&event, "{s}/building-{d:0>20}-000000000-XXXXXX", .{ dir_slice, sequence }) catch break :blk;
        if (c.mkdtemp(&event) == null) break :blk;
        const event_z: [*:0]const u8 = @ptrCast(&event);
        const event_slice = std.mem.span(event_z);

        const before_item = rt.bufPrintZ(&item, "{s}/before", .{event_slice}) catch break :blk;
        if (putFile(before_item.ptr, before, before_size) != 0) break :blk;
        const after_item = rt.bufPrintZ(&item, "{s}/after", .{event_slice}) catch break :blk;
        if (putFile(after_item.ptr, after, after_size) != 0) break :blk;

        const turn_slice = if (defer_flag != 0) rt.cstrSlice(turn) else "";
        const meta_len: usize = @intCast(@min(meta.len - 1, @as(usize, @intCast(@max(0, c.snprintf(
            &meta,
            meta.len,
            "%s\n%s\n%s\n",
            author,
            operation,
            if (turn_slice.len > 0) turn else @as([*c]const u8, ""),
        ))))));

        const meta_item = rt.bufPrintZ(&item, "{s}/meta", .{event_slice}) catch break :blk;
        if (putFile(meta_item.ptr, &meta, meta_len) != 0) break :blk;

        const path_item = rt.bufPrintZ(&item, "{s}/path", .{dir_slice}) catch break :blk;
        const file_slice = rt.cstrSlice(file);
        if (c.access(path_item.ptr, c.F_OK) != 0 and putFile(path_item.ptr, file_slice.ptr, file_slice.len) != 0) break :blk;

        if (syncDirectory(event_z) != 0) break :blk;
        const slash = std.mem.lastIndexOfScalar(u8, event_slice, '/') orelse break :blk;
        const base_name = event_slice[slash + 1 ..];
        if (!std.mem.startsWith(u8, base_name, "building-")) break :blk;
        const ready_z = rt.bufPrintZ(&ready, "{s}/pending-{s}", .{ dir_slice, base_name["building-".len..] }) catch break :blk;
        if (c.rename(event_z, ready_z.ptr) != 0 or syncDirectory(dir_z) != 0) break :blk;

        durable = true;
        failed = if (defer_flag != 0) false else (replay(dir_z, file) != 0);
    }

    if (fd >= 0) _ = c.close(fd);
    if (failed) {
        setError(err_buf, error_size, "File changed but nab history failed; saved snapshots (if written) remain in the alock state directory for retry");
    }
    return if (failed) (if (durable) @as(c_int, 1) else @as(c_int, -1)) else 0;
}

pub export fn history_record_turn(
    turn: [*c]const u8,
    defer_flag: c_int,
    file: [*c]const u8,
    author: [*c]const u8,
    operation: [*c]const u8,
    before: ?*const anyopaque,
    before_size: usize,
    after: ?*const anyopaque,
    after_size: usize,
    err_buf: [*c]u8,
    error_size: usize,
) c_int {
    return historyRecordImpl(turn, defer_flag, file, author, operation, before, before_size, after, after_size, err_buf, error_size, 0);
}

pub export fn history_record_account(
    file: [*c]const u8,
    author: [*c]const u8,
    operation: [*c]const u8,
    before: ?*const anyopaque,
    before_size: usize,
    after: ?*const anyopaque,
    after_size: usize,
    err_buf: [*c]u8,
    error_size: usize,
) c_int {
    return historyRecordImpl("", 0, file, author, operation, before, before_size, after, after_size, err_buf, error_size, 1);
}

pub export fn history_record(
    file: [*c]const u8,
    author: [*c]const u8,
    operation: [*c]const u8,
    before: ?*const anyopaque,
    before_size: usize,
    after: ?*const anyopaque,
    after_size: usize,
    err_buf: [*c]u8,
    error_size: usize,
) c_int {
    return history_record_turn("", 0, file, author, operation, before, before_size, after, after_size, err_buf, error_size);
}

pub export fn history_flush(file: [*c]const u8) c_int {
    var err_buf: [512]u8 = undefined;
    var dir: [path_max]u8 = undefined;
    var lock_path: [path_max]u8 = undefined;

    const enabled = history_enabled(&err_buf, err_buf.len);
    if (enabled <= 0) return enabled;
    if (location(file, &dir) != 0) return -1;
    const dir_z: [*:0]const u8 = @ptrCast(&dir);
    const lock_z = rt.bufPrintZ(&lock_path, "{s}/lock", .{std.mem.span(dir_z)}) catch return -1;
    const fd = c.open(lock_z.ptr, c.O_CREAT | c.O_RDWR | c.O_NOFOLLOW, @as(c_uint, 0o600));
    if (fd < 0) return -1;
    defer _ = c.close(fd);
    return if (c.flock(fd, c.LOCK_EX) != 0 or replay(dir_z, file) != 0) -1 else 0;
}

fn isLowerHex64(s: []const u8) bool {
    if (s.len != 64) return false;
    for (s) |ch| if (!((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'))) return false;
    return true;
}

pub export fn history_recover() void {
    var state: [path_max]u8 = undefined;
    var path: [path_max]u8 = undefined;
    var file: [path_max]u8 = undefined;

    const xdg = rt.cstrSlice(c.getenv("XDG_STATE_HOME"));
    const home_ptr = c.getenv("HOME");
    const state_z = if (xdg.len > 0)
        rt.bufPrintZ(&state, "{s}/alock", .{xdg}) catch return
    else if (home_ptr != null)
        rt.bufPrintZ(&state, "{s}/.local/state/alock", .{rt.cstrSlice(home_ptr)}) catch return
    else
        return;

    const dir = c.opendir(state_z.ptr) orelse return;
    defer _ = c.closedir(dir);

    while (c.readdir(dir)) |entry| {
        const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
        if (!isLowerHex64(name)) continue;
        const path_z = rt.bufPrintZ(&path, "{s}/{s}/path", .{ state_z, name }) catch continue;
        const fd = c.open(path_z.ptr, c.O_RDONLY | c.O_NOFOLLOW);
        if (fd < 0) continue;
        const size = c.read(fd, &file, file.len - 1);
        _ = c.close(fd);
        if (size <= 0) continue;
        const len: usize = @intCast(size);
        file[len] = 0;
        if (history_flush(&file) != 0) {
            var msg_buf: [path_max + 128]u8 = undefined;
            if (std.fmt.bufPrint(&msg_buf, "coact: pending history recovery failed for {s}\n", .{file[0..len]})) |msg| {
                _ = io.writeAllFd(c.STDERR_FILENO, msg);
            } else |_| {}
        }
    }
}

pub export fn history_command(file: [*c]const u8, retry: c_int) c_int {
    var dir: [path_max]u8 = undefined;
    var archive: [path_max]u8 = undefined;
    var lock_path: [path_max]u8 = undefined;

    if (location(file, &dir) != 0) return 1;
    const dir_z: [*:0]const u8 = @ptrCast(&dir);
    const dir_slice = std.mem.span(dir_z);
    const lock_z = rt.bufPrintZ(&lock_path, "{s}/lock", .{dir_slice}) catch return 1;
    if (archivePath(file, &archive) != 0) return 1;

    const fd = c.open(lock_z.ptr, c.O_CREAT | c.O_RDWR | c.O_NOFOLLOW, @as(c_uint, 0o600));
    if (fd < 0) return 1;
    defer _ = c.close(fd);
    if (c.flock(fd, c.LOCK_EX) != 0) return 1;

    var result: c_int = if (retry != 0) replay(dir_z, file) else 0;
    if (result != 0) {
        var msg_buf: [path_max + 128]u8 = undefined;
        if (std.fmt.bufPrint(&msg_buf, "coact: pending nab snapshots could not be replayed in {s}\n", .{dir_slice})) |msg| {
            _ = io.writeAllFd(c.STDERR_FILENO, msg);
        } else |_| {}
    } else {
        var st: c.struct_stat = undefined;
        const archive_z: [*:0]const u8 = @ptrCast(&archive);
        if (c.lstat(archive_z, &st) != 0 or (st.st_mode & c.S_IFMT) != c.S_IFREG or st.st_uid != c.getuid()) return 1;
        var arg0 = "nab".*;
        var arg1 = "log".*;
        var args = [_][*c]u8{ &arg0, &arg1, &archive, null };
        result = c.alock_nab_main(3, &args);
    }
    return if (result != 0) 1 else 0;
}
