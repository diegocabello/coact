//! Separate-account filesystem, security checks, streaming hashing, and DTOB envelope helpers.
const std = @import("std");
const builtin = @import("builtin");
const rt = @import("c.zig");
const c = rt.c;
const config = @import("config.zig");

const os_c = c;

const sock_path: [:0]const u8 = config.alock_sock_dir ++ "/daemon.sock";
const PATH_MAX: usize = c.PATH_MAX;

pub fn isDir(mode: c.mode_t) bool {
    return (mode & c.S_IFMT) == c.S_IFDIR;
}
pub fn isReg(mode: c.mode_t) bool {
    return (mode & c.S_IFMT) == c.S_IFREG;
}
pub fn isLnk(mode: c.mode_t) bool {
    return (mode & c.S_IFMT) == c.S_IFLNK;
}

fn peerUid(fd: c_int, uid: *c.uid_t) c_int {
    if (builtin.os.tag == .macos) {
        var gid: c.gid_t = 0;
        return c.getpeereid(fd, uid, &gid);
    } else {
        var peer: os_c.struct_ucred = undefined;
        var len: c.socklen_t = @sizeOf(os_c.struct_ucred);
        if (c.getsockopt(fd, c.SOL_SOCKET, os_c.SO_PEERCRED, &peer, &len) != 0) return -1;
        uid.* = peer.uid;
        return 0;
    }
}

fn safeAcl(path: [*:0]const u8, directory: bool) bool {
    if (builtin.os.tag == .macos) {
        const acl = os_c.acl_get_file(path, os_c.ACL_TYPE_EXTENDED);
        if (acl == null) {
            var st: c.struct_stat = undefined;
            return rt.errnoVal() == c.ENOENT and c.lstat(path, &st) == 0;
        }
        defer _ = os_c.acl_free(@ptrCast(acl));
        var entry: os_c.acl_entry_t = null;
        var next: c_int = os_c.ACL_FIRST_ENTRY;
        while (os_c.acl_get_entry(acl, next, &entry) == 0) {
            var tag: os_c.acl_tag_t = 0;
            if (!directory or os_c.acl_get_tag_type(entry, &tag) != 0 or tag != os_c.ACL_EXTENDED_DENY) return false;
            next = os_c.ACL_NEXT_ENTRY;
        }
        return true;
    } else {
        if (os_c.getxattr(path, "system.posix_acl_access", null, 0) >= 0) return false;
        const err = rt.errnoVal();
        return err == os_c.ENODATA or err == os_c.ENOTSUP;
    }
}

fn protectedPath(path: [*:0]const u8, directory: bool) bool {
    var st: c.struct_stat = undefined;
    if (c.lstat(path, &st) != 0 or (st.st_uid != 0 and st.st_uid != c.getuid()) or !safeAcl(path, directory)) return false;
    if (directory) {
        const sticky = st.st_uid == 0 and (st.st_mode & c.S_ISVTX) != 0;
        return isDir(st.st_mode) and ((st.st_mode & 0o22) == 0 or sticky);
    }
    return isReg(st.st_mode) and st.st_nlink == 1 and (st.st_mode & 0o22) == 0;
}

pub fn parentsSafe(path: [*:0]const u8) bool {
    const slice = std.mem.span(path);
    if (slice.len >= PATH_MAX or slice.len == 0 or slice[0] != '/') return false;
    var parent: [PATH_MAX]u8 = undefined;
    @memcpy(parent[0..slice.len], slice);
    parent[slice.len] = 0;
    var end: usize = slice.len;
    while (std.mem.lastIndexOfScalar(u8, parent[0..end], '/')) |slash| {
        parent[slash] = 0;
        const dir: [*:0]const u8 = if (parent[0] != 0) @ptrCast(&parent) else "/";
        if (!protectedPath(dir, true)) return false;
        if (parent[0] == 0) break;
        end = slash;
    }
    return true;
}

pub fn safeLink(path: [*:0]const u8) bool {
    var st: c.struct_stat = undefined;
    return c.lstat(path, &st) == 0 and isLnk(st.st_mode) and
        (st.st_uid == c.getuid() or st.st_uid == 0) and st.st_nlink == 1;
}

fn targetPathMode(root: [*:0]const u8, relative: [*:0]const u8, path: [*]u8, allow_link: bool) bool {
    const rel = std.mem.span(relative);
    if (rel.len == 0 or rel[0] == '/') return false;
    var idx: usize = 0;
    while (true) {
        const slash = std.mem.indexOfScalarPos(u8, rel, idx, '/');
        const end = slash orelse rel.len;
        const seg = rel[idx..end];
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        if (slash) |s| idx = s + 1 else break;
    }
    const root_slice = std.mem.span(root);
    const prefix: [*:0]const u8 = if (std.mem.eql(u8, root_slice, "/")) "" else root;
    const written = c.snprintf(path, PATH_MAX, "%s/%s", prefix, relative);
    if (written < 0 or @as(usize, @intCast(written)) >= PATH_MAX) return false;
    const path_z: [*:0]const u8 = @ptrCast(path);
    if (!parentsSafe(path_z)) return false;
    var st: c.struct_stat = undefined;
    if (c.lstat(path_z, &st) < 0) return rt.errnoVal() == c.ENOENT;
    return protectedPath(path_z, false) or (allow_link and safeLink(path_z));
}

pub export fn account_target(root: [*:0]const u8, relative: [*:0]const u8, out: [*]u8) callconv(.c) c_int {
    return if (targetPathMode(root, relative, out, false)) 1 else 0;
}

pub export fn account_target_mode(root: [*:0]const u8, relative: [*:0]const u8, out: [*]u8, allow_link: c_int) callconv(.c) c_int {
    return if (targetPathMode(root, relative, out, allow_link != 0)) 1 else 0;
}

pub export fn account_safe(path: [*:0]const u8) callconv(.c) c_int {
    var st: c.struct_stat = undefined;
    if (!parentsSafe(path)) return 0;
    if (c.lstat(path, &st) < 0) return if (rt.errnoVal() == c.ENOENT) 1 else 0;
    return if (protectedPath(path, false)) 1 else 0;
}

pub export fn account_safe_link(path: [*:0]const u8) callconv(.c) c_int {
    return if (parentsSafe(path) and safeLink(path)) 1 else 0;
}

pub export fn account_peer(fd: c_int, uid: c_uint) callconv(.c) c_int {
    var peer: c.uid_t = 0;
    return if (peerUid(fd, &peer) == 0 and peer == @as(c.uid_t, @intCast(uid))) 1 else 0;
}

var account_stopping: c.sig_atomic_t = 0;
var control_line: [64]u8 = std.mem.zeroes([64]u8);
var control_length: usize = 0;

fn accountSignal(signo: c_int) callconv(.c) void {
    _ = signo;
    @as(*volatile c.sig_atomic_t, &account_stopping).* = 1;
}

pub export fn account_activity_connect() c_int {
    return c.ipc_connect(sock_path.ptr);
}

pub export fn account_signals() void {
    _ = c.signal(c.SIGINT, accountSignal);
    _ = c.signal(c.SIGTERM, accountSignal);
    var sa = std.mem.zeroes(std.c.Sigaction);
    sa.handler = .{ .handler = std.c.SIG.IGN };
    _ = std.c.sigaction(std.c.SIG.PIPE, &sa, null);
}

pub export fn account_stopped() c_int {
    return if (@as(*volatile c.sig_atomic_t, &account_stopping).* != 0) 1 else 0;
}

pub export fn account_control() c_int {
    var fd = c.struct_pollfd{
        .fd = c.STDIN_FILENO,
        .events = c.POLLIN,
        .revents = 0,
    };
    while (c.poll(&fd, 1, 0) > 0 and (fd.revents & (c.POLLIN | c.POLLHUP)) != 0) {
        var byte: u8 = 0;
        if (c.read(c.STDIN_FILENO, &byte, 1) != 1) return 2;
        if (byte == '\n') {
            control_line[control_length] = 0;
            const len = control_length;
            control_length = 0;
            if (std.mem.eql(u8, control_line[0..len], "conclude")) return 1;
        } else if (control_length < control_line.len - 1) {
            control_line[control_length] = byte;
            control_length += 1;
        }
    }
    return 0;
}

pub export fn account_content_limit() usize {
    return config.content_limit;
}

pub fn openRegular(path_z: [*:0]const u8, limit: usize, st_out: *c.struct_stat) c_int {
    const fd = c.open(path_z, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) return -1;
    if (c.fstat(fd, st_out) != 0 or !isReg(st_out.st_mode) or
        st_out.st_size < 0 or @as(u64, @intCast(st_out.st_size)) > limit)
    {
        _ = c.close(fd);
        rt.setErrno(c.EINVAL);
        return -1;
    }
    return fd;
}

pub fn readSymlinkTarget(path_z: [*:0]const u8, out_buf: *[4096]u8) ?[]const u8 {
    const n = c.readlink(path_z, out_buf, out_buf.len);
    if (n < 0 or @as(usize, @intCast(n)) >= out_buf.len) return null;
    return out_buf[0..@intCast(n)];
}

pub fn readRegularSlice(path_z: [*:0]const u8, limit: usize, mode_out: *c.mode_t) ?[]u8 {
    var st: c.struct_stat = undefined;
    const fd = openRegular(path_z, limit, &st);
    if (fd < 0) return null;
    defer _ = c.close(fd);
    const file_size: usize = @intCast(st.st_size);
    mode_out.* = st.st_mode & 0o777;
    const buf = rt.allocator.alloc(u8, file_size) catch return null;
    if (file_size > 0 and !readExactFd(fd, buf)) {
        rt.allocator.free(buf);
        return null;
    }
    return buf;
}

pub fn publishTemp(temp_z: [*:0]const u8, dst_z: [*:0]const u8, exists: bool) bool {
    const ok = (if (exists) c.rename(temp_z, dst_z) else c.link(temp_z, dst_z)) == 0;
    if (!exists or !ok) _ = c.unlink(temp_z);
    return ok;
}

pub fn replaceSymlink(
    path: []const u8,
    path_z: [*:0]const u8,
    target: []const u8,
) error{ InvalidTarget, PathTooLong, CreateFailed, ReplaceFailed }!void {
    if (target.len == 0 or target.len >= 4096 or
        std.mem.indexOfScalar(u8, target, 0) != null or
        std.mem.indexOfScalar(u8, target, '\n') != null)
    {
        return error.InvalidTarget;
    }
    var target_buf: [4096]u8 = undefined;
    @memcpy(target_buf[0..target.len], target);
    target_buf[target.len] = 0;
    var temp: [4096]u8 = undefined;
    const temp_z = rt.bufPrintZ(&temp, "{s}.alock-XXXXXX", .{path}) catch return error.PathTooLong;
    const fd = c.mkstemp(temp_z.ptr);
    if (fd < 0) return error.CreateFailed;
    _ = c.close(fd);
    if (c.unlink(temp_z.ptr) != 0 or c.symlink(@ptrCast(&target_buf), temp_z.ptr) != 0 or c.rename(temp_z.ptr, path_z) != 0) {
        _ = c.unlink(temp_z.ptr);
        return error.ReplaceFailed;
    }
}

pub fn ipcRpc(fd: c_int, request: ?*const c.DtobValue) ?*c.DtobValue {
    var size: usize = 0;
    const encoded = c.dtob_encode_wire(request, &size);
    const failed = encoded == null or c.ipc_send(fd, encoded, size) != 0;
    c.free(encoded);
    const recv_bytes = if (failed) null else c.ipc_recv(fd, &size);
    const result = if (recv_bytes != null) c.dtob_decode(recv_bytes, size) else null;
    c.free(recv_bytes);
    return result;
}

fn readBoundedC(path: [*c]const u8, limit: usize, allow_enoent: bool, size: [*c]usize, mode: ?[*c]c_uint, exists: ?[*c]c_int) [*c]u8 {
    if (size != null) size.* = 0;
    if (mode) |m| if (m != null) {
        m.* = 0o644;
    };
    if (exists) |e| if (e != null) {
        e.* = 0;
    };
    if (path == null or size == null) return null;
    if (mode) |m| if (m == null) return null;
    if (exists) |e| if (e == null) return null;

    var st: c.struct_stat = undefined;
    const fd = openRegular(@ptrCast(path), limit, &st);
    if (fd < 0) return if (allow_enoent and rt.errnoVal() == c.ENOENT) @ptrCast(c.calloc(1, 1)) else null;
    defer _ = c.close(fd);

    const file_size: usize = @intCast(st.st_size);
    size.* = file_size;
    if (mode) |m| m.* = @intCast(st.st_mode & 0o777);
    if (exists) |e| e.* = 1;
    const raw = c.malloc(file_size + 1) orelse return null;
    const dst: [*]u8 = @ptrCast(raw);
    if (file_size > 0 and !readExactFd(fd, dst[0..file_size])) {
        c.free(raw);
        return null;
    }
    return dst;
}

pub export fn account_read(path: [*c]const u8, size: [*c]usize, mode: [*c]c_uint, exists: [*c]c_int) [*c]u8 {
    return readBoundedC(path, config.content_limit, true, size, mode, exists);
}

pub const snap_inline_limit: usize = 256 * 1024;
const io_chunk: usize = 65536;

pub fn writeAllFd(fd: c_int, data: []const u8) bool {
    var pos: usize = 0;
    while (pos < data.len) {
        const n = c.write(fd, data.ptr + pos, data.len - pos);
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n <= 0) return false;
        pos += @intCast(n);
    }
    return true;
}

pub fn readExactFd(fd: c_int, buf: []u8) bool {
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = c.read(fd, buf.ptr + pos, buf.len - pos);
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n <= 0) return false;
        pos += @intCast(n);
    }
    return true;
}

pub fn preadAll(fd: c_int, buf: []u8, offset: u64) bool {
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = c.pread(fd, buf.ptr + pos, buf.len - pos, @intCast(offset + pos));
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n <= 0) return false;
        pos += @intCast(n);
    }
    return true;
}

pub fn pwriteAll(fd: c_int, buf: []const u8, offset: u64) bool {
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = c.pwrite(fd, buf.ptr + pos, buf.len - pos, @intCast(offset + pos));
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n <= 0) return false;
        pos += @intCast(n);
    }
    return true;
}

fn copyFdStreaming(src_fd: c_int, dst_fd: c_int) bool {
    var buf: [io_chunk]u8 = undefined;
    while (true) {
        const n = c.read(src_fd, &buf, buf.len);
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n < 0) return false;
        if (n == 0) return true;
        if (!writeAllFd(dst_fd, buf[0..@intCast(n)])) return false;
    }
}

/// Create a new 0600 file at `dst_z` (must not exist) as a CoW clone of `src_z`,
/// falling back to a 64 KiB streaming copy across filesystems (used by syntax checker).
pub fn cloneOrCopyNew(src_z: [*:0]const u8, dst_z: [*:0]const u8) bool {
    if (builtin.os.tag == .macos) {
        var st: c.struct_stat = undefined;
        if (c.lstat(src_z, &st) == 0 and isReg(st.st_mode) and c.clonefile(src_z, dst_z, c.CLONE_NOFOLLOW) == 0) {
            const fd = c.open(dst_z, c.O_RDONLY | c.O_NOFOLLOW);
            if (fd < 0) {
                _ = c.unlink(dst_z);
                return false;
            }
            const ok = c.fchmod(fd, 0o600) == 0;
            _ = c.close(fd);
            if (!ok) _ = c.unlink(dst_z);
            return ok;
        }
    }
    const src_fd = c.open(src_z, c.O_RDONLY | c.O_NOFOLLOW);
    if (src_fd < 0) return false;
    defer _ = c.close(src_fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(src_fd, &st) != 0 or !isReg(st.st_mode)) return false;

    const dst_fd = c.open(dst_z, c.O_CREAT | c.O_EXCL | c.O_RDWR | c.O_NOFOLLOW, @as(c_uint, 0o600));
    if (dst_fd < 0) return false;
    var ok = if (builtin.os.tag == .linux) (c.ioctl(dst_fd, c.FICLONE, src_fd) == 0) else false;
    if (!ok) ok = copyFdStreaming(src_fd, dst_fd);
    if (c.close(dst_fd) != 0) ok = false;
    if (!ok) _ = c.unlink(dst_z);
    return ok;
}

fn finishBlake3Hex(h: *std.crypto.hash.Blake3, out: *[65]u8) []const u8 {
    var digest: [32]u8 = undefined;
    h.final(&digest);
    out[0..64].* = std.fmt.bytesToHex(digest, .lower);
    out[64] = 0;
    return out[0..64];
}

pub fn hashBytesHex(data: []const u8, out: *[65]u8) []const u8 {
    var h = std.crypto.hash.Blake3.init(.{});
    h.update(data);
    return finishBlake3Hex(&h, out);
}

pub fn hashBytes16(data: []const u8, out: *[16]u8) void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(data, &digest, .{});
    @memcpy(out, digest[0..16]);
}

pub fn hashFdRange(fd: c_int, offset: u64, len: usize, digest: *[32]u8) bool {
    var h = std.crypto.hash.Blake3.init(.{});
    var buf: [io_chunk]u8 = undefined;
    var done: usize = 0;
    while (done < len) {
        const n = @min(len - done, io_chunk);
        if (!preadAll(fd, buf[0..n], offset + done)) return false;
        h.update(buf[0..n]);
        done += n;
    }
    h.final(digest);
    return true;
}

pub fn hashFdRange16(fd: c_int, offset: u64, len: usize, out: *[16]u8) bool {
    var digest: [32]u8 = undefined;
    if (!hashFdRange(fd, offset, len, &digest)) return false;
    @memcpy(out, digest[0..16]);
    return true;
}

pub fn hashFd(fd: c_int, out: *[65]u8) bool {
    var h = std.crypto.hash.Blake3.init(.{});
    var buf: [io_chunk]u8 = undefined;
    var off: u64 = 0;
    while (true) {
        const n = c.pread(fd, &buf, buf.len, @intCast(off));
        if (n < 0 and rt.errnoVal() == c.EINTR) continue;
        if (n < 0) return false;
        if (n == 0) break;
        const un: usize = @intCast(n);
        h.update(buf[0..un]);
        off += un;
    }
    _ = finishBlake3Hex(&h, out);
    return true;
}

pub fn hashPath(path_z: [*:0]const u8, limit: usize, out: *[65]u8) bool {
    var st: c.struct_stat = undefined;
    const fd = openRegular(path_z, limit, &st);
    if (fd < 0) return false;
    defer _ = c.close(fd);
    return hashFd(fd, out);
}

pub const hash_chunks: usize = 32;

/// Compute up to 32 128-bit chunk hashes over `[lo..hi]` relative to `base_off`.
/// When `from_end` is true, `lo..hi` are distances from `range_end = base_off + range_len` going backward.
pub fn computeChunkHashes(
    data_opt: ?[]const u8,
    fd: c_int,
    base_off: usize,
    range_len: usize,
    lo: usize,
    hi: usize,
    from_end: bool,
    out: *[hash_chunks * 16]u8,
) ?[]const u8 {
    if (hi <= lo or hi > range_len) return out[0..0];
    const span = hi - lo;
    const k: usize = @min(hash_chunks, span);
    for (0..k) |i| {
        const d_lo = lo + (i * span) / k;
        const d_hi = lo + ((i + 1) * span) / k;
        const off = if (from_end) base_off + (range_len - d_hi) else base_off + d_lo;
        const len = d_hi - d_lo;
        const slot: *[16]u8 = out[i * 16 ..][0..16];
        if (data_opt) |d| {
            if (off > d.len or len > d.len - off) return null;
            hashBytes16(d[off .. off + len], slot);
        } else {
            if (!hashFdRange16(fd, off, len, slot)) return null;
        }
    }
    return out[0 .. k * 16];
}

/// Zero-disk file snapshot: small files (<= 256 KiB) live in RAM; large files keep only
/// size + BLAKE3-256 (+ optional <= 256 KiB locked ancestor slice) and stream directly from `path`.
pub const Snap = struct {
    data: ?[]u8 = null,
    ancestor: ?[]u8 = null,
    len: usize = 0,
    blake3: [65]u8 = @splat(0),

    pub fn deinit(self: *Snap) void {
        if (self.data) |d| rt.allocator.free(d);
        if (self.ancestor) |a| rt.allocator.free(a);
        self.* = .{};
    }

    pub fn blake3Hex(self: *const Snap) []const u8 {
        return self.blake3[0..64];
    }

    pub fn view(bytes: []const u8) Snap {
        return .{ .data = @constCast(bytes), .len = bytes.len };
    }

    pub fn fromBytes(bytes: []const u8) !Snap {
        const copy = try rt.allocator.dupe(u8, bytes);
        var snap: Snap = .{ .data = copy, .len = copy.len };
        _ = hashBytesHex(copy, &snap.blake3);
        return snap;
    }

    pub fn fromPath(path_z: [*:0]const u8, mode_out: *c_uint, exists_out: *bool) !Snap {
        mode_out.* = 0o644;
        exists_out.* = false;
        var st: c.struct_stat = undefined;
        const fd = openRegular(path_z, config.content_limit, &st);
        if (fd < 0) {
            if (rt.errnoVal() == c.ENOENT) {
                var snap: Snap = .{ .data = try rt.allocator.alloc(u8, 0), .len = 0 };
                _ = hashBytesHex(&.{}, &snap.blake3);
                return snap;
            }
            return error.IoError;
        }
        defer _ = c.close(fd);

        const size: usize = @intCast(st.st_size);
        mode_out.* = @intCast(st.st_mode & 0o777);
        exists_out.* = true;

        if (size <= snap_inline_limit) {
            const buf = try rt.allocator.alloc(u8, size);
            errdefer rt.allocator.free(buf);
            if (size > 0 and !readExactFd(fd, buf)) return error.IoError;
            var snap: Snap = .{ .data = buf, .len = size };
            _ = hashBytesHex(buf, &snap.blake3);
            return snap;
        }

        var snap: Snap = .{ .len = size };
        if (!hashFd(fd, &snap.blake3)) return error.IoError;
        return snap;
    }

    pub fn captureAncestor(self: *Snap, path_z: [*:0]const u8, start: usize, len: usize) !void {
        if (self.data != null or len > snap_inline_limit) return;
        const slice = try self.readSlice(path_z, start, len);
        if (self.ancestor) |old| rt.allocator.free(old);
        self.ancestor = slice;
    }

    pub fn readSlice(self: *const Snap, path_z: [*:0]const u8, start: usize, len: usize) ![]u8 {
        if (start > self.len or len > self.len - start) return error.InvalidRange;
        const out = try rt.allocator.alloc(u8, len);
        errdefer rt.allocator.free(out);
        if (len == 0) return out;
        if (self.data) |d| {
            @memcpy(out, d[start .. start + len]);
            return out;
        }
        const fd = c.open(path_z, c.O_RDONLY | c.O_NOFOLLOW);
        if (fd < 0) return error.IoError;
        defer _ = c.close(fd);
        if (!preadAll(fd, out, start)) return error.IoError;
        return out;
    }

    pub fn toBytes(self: *const Snap, path_z: [*:0]const u8) ![]u8 {
        return self.readSlice(path_z, 0, self.len);
    }

    pub fn countNewlines(self: *const Snap, path_z: [*:0]const u8, start: usize, len: usize) !usize {
        if (start > self.len or len > self.len - start) return error.InvalidRange;
        if (self.data) |d| return std.mem.count(u8, d[start .. start + len], "\n");
        const fd = c.open(path_z, c.O_RDONLY | c.O_NOFOLLOW);
        if (fd < 0) return error.IoError;
        defer _ = c.close(fd);
        var buf: [io_chunk]u8 = undefined;
        var pos: usize = 0;
        var total: usize = 0;
        while (pos < len) {
            const n = @min(len - pos, io_chunk);
            if (!preadAll(fd, buf[0..n], start + pos)) return error.IoError;
            total += std.mem.count(u8, buf[0..n], "\n");
            pos += n;
        }
        return total;
    }

    pub fn computeRange(self: *const Snap, path_z: [*:0]const u8, ls: u64, le: u64) !c.AccountRange {
        if (ls == 0 or le < ls or le > std.math.maxInt(u32)) return error.InvalidRange;
        var line: u64 = 1;
        var start_off: ?usize = if (ls == 1) 0 else null;
        var end_off: usize = self.len;
        var found_end = false;
        var last_byte: u8 = '\n';

        var fd: c_int = -1;
        if (self.data == null) {
            fd = c.open(path_z, c.O_RDONLY | c.O_NOFOLLOW);
            if (fd < 0) return error.IoError;
        }
        defer if (fd >= 0) {
            _ = c.close(fd);
        };

        var buf: [io_chunk]u8 = undefined;
        var pos: usize = 0;
        while (pos < self.len) {
            const chunk: []const u8 = if (self.data) |d| d[pos..] else blk: {
                const n = @min(self.len - pos, io_chunk);
                if (!preadAll(fd, buf[0..n], pos)) return error.IoError;
                break :blk buf[0..n];
            };
            last_byte = chunk[chunk.len - 1];
            for (chunk, 0..) |b, i| {
                if (b == '\n') {
                    line += 1;
                    if (line == ls) start_off = pos + i + 1;
                    if (line == le + 1 and !found_end) {
                        end_off = pos + i + 1;
                        found_end = true;
                    }
                }
            }
            pos += chunk.len;
        }
        if (self.len > 0 and last_byte != '\n') {
            line += 1;
            if (line == ls) start_off = self.len;
            if (line == le + 1 and !found_end) {
                end_off = self.len;
                found_end = true;
            }
        }
        const start = start_off orelse return error.BeyondEof;
        return .{
            .start = @intCast(start),
            .length = @intCast(end_off - start),
            .line_start = @intCast(ls),
            .line_end = @intCast(le),
        };
    }

    fn verifyClonedFd(self: *const Snap, fd: c_int) bool {
        var st: c.struct_stat = undefined;
        if (c.fstat(fd, &st) != 0 or !isReg(st.st_mode) or
            st.st_size < 0 or @as(u64, @intCast(st.st_size)) != self.len)
        {
            return false;
        }
        if (self.data) |d| {
            var block: [io_chunk]u8 = undefined;
            var off: usize = 0;
            while (off < d.len) {
                const n = @min(d.len - off, io_chunk);
                if (!preadAll(fd, block[0..n], off) or !std.mem.eql(u8, block[0..n], d[off .. off + n])) return false;
                off += n;
            }
            return true;
        }
        var hbuf: [65]u8 = undefined;
        return hashFd(fd, &hbuf) and std.mem.eql(u8, hbuf[0..64], self.blake3Hex());
    }

    /// Build a CoW-cloned replacement temp file at `temp_z` (mutated in-place by `mkstemp`)
    /// with `[start..start+length]` replaced by `rep`, writing only changed blocks.
    /// When `exact_segments` is true (buffer-backed daemon mode), segments are diffed
    /// in-order without rounding unchanged neighbors into a 64 KiB block write.
    pub fn buildSplicedTempAt(
        self: *const Snap,
        source_z: ?[*:0]const u8,
        temp_z: [:0]u8,
        start: usize,
        length: usize,
        rep: []const u8,
        mode: c_uint,
        written_out: *usize,
        cloned_out: *c_int,
        exact_segments: bool,
    ) bool {
        written_out.* = 0;
        cloned_out.* = 0;
        if (start > self.len or length > self.len - start) return false;
        const max_isize: usize = @intCast(std.math.maxInt(isize));
        if (rep.len > max_isize - (self.len - length)) {
            rt.setErrno(c.EFBIG);
            return false;
        }
        const total = self.len - length + rep.len;
        var fd = c.mkstemp(temp_z.ptr);
        if (fd < 0) return false;

        if (source_z) |src| {
            if (builtin.os.tag == .macos) {
                var sst: c.struct_stat = undefined;
                if (c.lstat(src, &sst) == 0 and isReg(sst.st_mode)) {
                    _ = c.close(fd);
                    if (c.unlink(temp_z.ptr) != 0) return false;
                    if (c.clonefile(src, temp_z.ptr, c.CLONE_NOFOLLOW) == 0) {
                        const rfd = c.open(temp_z.ptr, c.O_RDONLY | c.O_NOFOLLOW);
                        var st: c.struct_stat = undefined;
                        if (rfd < 0 or c.fstat(rfd, &st) != 0 or !isReg(st.st_mode) or c.fchmod(rfd, 0o600) != 0) {
                            if (rfd >= 0) _ = c.close(rfd);
                            _ = c.unlink(temp_z.ptr);
                            return false;
                        }
                        _ = c.close(rfd);
                        fd = c.open(temp_z.ptr, c.O_RDWR | c.O_NOFOLLOW);
                        if (fd < 0) {
                            _ = c.unlink(temp_z.ptr);
                            return false;
                        }
                        if (self.verifyClonedFd(fd)) cloned_out.* = 1;
                    } else {
                        fd = c.open(temp_z.ptr, c.O_CREAT | c.O_EXCL | c.O_RDWR | c.O_NOFOLLOW, @as(c_uint, 0o600));
                        if (fd < 0) return false;
                    }
                }
            } else if (builtin.os.tag == .linux) {
                const sfd = c.open(src, c.O_RDONLY | c.O_NOFOLLOW);
                if (sfd >= 0) {
                    defer _ = c.close(sfd);
                    var sst: c.struct_stat = undefined;
                    if (c.fstat(sfd, &sst) == 0 and isReg(sst.st_mode) and
                        c.ioctl(fd, c.FICLONE, sfd) == 0 and self.verifyClonedFd(fd))
                    {
                        cloned_out.* = 1;
                    }
                }
            }
        }

        const is_cloned = cloned_out.* != 0;
        const same_size = (length == rep.len);
        var failed = false;

        if (exact_segments) {
            const before = self.data.?;
            const parts = [3][]const u8{ before[0..start], rep, before[start + length ..] };
            var off: usize = 0;
            for (parts, 0..) |part, idx| {
                if (failed) break;
                if (is_cloned and (idx == 0 or (idx == 2 and same_size))) {
                    off += part.len;
                    continue;
                }
                var pos: usize = 0;
                while (pos < part.len) {
                    const count = @min(part.len - pos, io_chunk);
                    const chunk = part[pos .. pos + count];
                    if (!is_cloned or off > before.len or count > before.len - off or
                        !std.mem.eql(u8, chunk, before[off .. off + count]))
                    {
                        if (!pwriteAll(fd, chunk, off)) {
                            failed = true;
                            break;
                        }
                        written_out.* += count;
                    }
                    pos += count;
                    off += count;
                }
            }
        } else {
            const src_fd: c_int = if (self.data == null)
                (if (source_z) |s| c.open(s, c.O_RDONLY | c.O_NOFOLLOW) else -1)
            else
                -1;
            if (self.data == null and src_fd < 0) {
                _ = c.close(fd);
                _ = c.unlink(temp_z.ptr);
                return false;
            }
            defer if (src_fd >= 0) {
                _ = c.close(src_fd);
            };

            const start_off: usize = if (is_cloned) (start / io_chunk) * io_chunk else 0;
            const end_off: usize = if (is_cloned and same_size)
                @min(total, ((start + rep.len + io_chunk - 1) / io_chunk) * io_chunk)
            else
                total;

            var new_blk: [io_chunk]u8 = undefined;
            var old_blk: [io_chunk]u8 = undefined;
            var off = start_off;
            while (off < end_off and !failed) {
                const count = @min(end_off - off, io_chunk);
                var filled: usize = 0;
                while (filled < count) {
                    const cur = off + filled;
                    const rem = count - filled;
                    if (cur < start) {
                        const take = @min(rem, start - cur);
                        if (!readSnapFdOrSlice(self.data, src_fd, cur, new_blk[filled .. filled + take])) {
                            failed = true;
                            break;
                        }
                        filled += take;
                    } else if (cur < start + rep.len) {
                        const take = @min(rem, start + rep.len - cur);
                        @memcpy(new_blk[filled .. filled + take], rep[cur - start .. cur - start + take]);
                        filled += take;
                    } else {
                        const src_pos = (cur - (start + rep.len)) + start + length;
                        if (!readSnapFdOrSlice(self.data, src_fd, src_pos, new_blk[filled .. filled + rem])) {
                            failed = true;
                            break;
                        }
                        filled += rem;
                    }
                }
                if (failed) break;

                var need_write = !is_cloned or off > self.len or count > self.len - off;
                if (!need_write) {
                    if (!readSnapFdOrSlice(self.data, src_fd, off, old_blk[0..count]) or
                        !std.mem.eql(u8, new_blk[0..count], old_blk[0..count]))
                    {
                        need_write = true;
                    }
                }
                if (need_write) {
                    if (!pwriteAll(fd, new_blk[0..count], off)) {
                        failed = true;
                        break;
                    }
                    written_out.* += count;
                }
                off += count;
            }
        }

        if (!failed) {
            failed = c.ftruncate(fd, @intCast(total)) != 0 or
                c.fchmod(fd, @intCast(mode)) != 0 or
                c.fsync(fd) != 0;
        }
        if (c.close(fd) != 0) failed = true;
        if (failed) {
            _ = c.unlink(temp_z.ptr);
            return false;
        }
        return true;
    }

    pub fn buildSplicedTemp(
        self: *const Snap,
        source_z: ?[*:0]const u8,
        temp_prefix: []const u8,
        start: usize,
        length: usize,
        rep: []const u8,
        mode: c_uint,
        temp_out: *[4096]u8,
        written_out: *usize,
        cloned_out: *c_int,
    ) bool {
        const temp_z = rt.bufPrintZ(temp_out, "{s}.alock-XXXXXX", .{temp_prefix}) catch return false;
        return self.buildSplicedTempAt(source_z, temp_z, start, length, rep, mode, written_out, cloned_out, false);
    }
};

pub fn buildReplacementTemp(
    temp_z: [:0]u8,
    source_z: ?[*:0]const u8,
    before: []const u8,
    start: usize,
    length: usize,
    content: []const u8,
    mode: c.mode_t,
    written_out: *usize,
    cloned_out: *c_int,
) bool {
    return Snap.view(before).buildSplicedTempAt(source_z, temp_z, start, length, content, @intCast(mode), written_out, cloned_out, true);
}

fn readSnapFdOrSlice(data: ?[]u8, fd: c_int, offset: usize, dst: []u8) bool {
    if (dst.len == 0) return true;
    if (data) |d| {
        if (offset > d.len or dst.len > d.len - offset) return false;
        @memcpy(dst, d[offset .. offset + dst.len]);
        return true;
    }
    return preadAll(fd, dst, offset);
}

fn writeAnyFd(fd: c_int, bytes: ?*const anyopaque, size: usize) bool {
    if (size == 0) return true;
    const base: [*]const u8 = @ptrCast(bytes orelse return false);
    return writeAllFd(fd, base[0..size]);
}

pub export fn account_publish(
    path: [*c]const u8,
    bytes: ?*const anyopaque,
    size: usize,
    mode: c_uint,
    exists: c_int,
) c_int {
    if (path == null) return -1;
    var tmp: [4096]u8 = undefined;
    const tmp_z = rt.bufPrintZ(&tmp, "{s}.alock-XXXXXX", .{rt.cstrSlice(path)}) catch return -1;

    const fd = c.mkstemp(tmp_z.ptr);
    if (fd < 0) return -1;

    var failed = c.fchmod(fd, @intCast(mode)) != 0 or
        !writeAnyFd(fd, bytes, size) or
        c.fsync(fd) != 0;
    if (c.close(fd) != 0) failed = true;
    if (!failed) {
        failed = !publishTemp(tmp_z.ptr, @ptrCast(path), exists != 0);
    } else {
        _ = c.unlink(tmp_z.ptr);
    }
    return if (failed) -1 else 0;
}

pub export fn account_user(name: [*c]const u8) c_int {
    if (name == null) return -1;
    const user = c.getpwnam(name);
    const self_uid = c.getuid();
    if (user == null or user.*.pw_uid == 0 or user.*.pw_uid == self_uid or self_uid == 0) return -1;
    return @intCast(user.*.pw_uid);
}

pub export fn account_root(path: [*c]const u8, out: [*c]u8) c_int {
    if (path == null or out == null) return -1;
    if (c.realpath(path, out) == null) return -1;
    var probe: [4096]u8 = undefined;
    _ = rt.bufPrintZ(&probe, "{s}/.alock-path-check", .{rt.cstrSlice(out)}) catch return -1;
    return if (account_safe(@ptrCast(&probe)) != 0) 0 else -1;
}

pub export fn account_temp(bytes: ?*const anyopaque, size: usize, out: [*c]u8) c_int {
    if (out == null) return -1;
    rt.copyStrZ(out[0..4096], "/tmp/alock-proposal-XXXXXX");
    const fd = c.mkstemp(out);
    if (fd < 0) return -1;
    var failed = !writeAnyFd(fd, bytes, size);
    if (c.close(fd) != 0) failed = true;
    if (failed) _ = c.unlink(out);
    return if (failed) -1 else 0;
}

pub export fn account_load(path: [*c]const u8, size: [*c]usize) [*c]u8 {
    return readBoundedC(path, config.frame_limit, false, size, null, null);
}

pub export fn account_daemon(request: ?*c.DtobValue) ?*c.DtobValue {
    var socket_buf: [4096]u8 = undefined;
    if (c.daemon_spawn("", &socket_buf, socket_buf.len) != 0) return null;
    const fd = c.ipc_connect(&socket_buf);
    if (fd < 0) return null;
    defer _ = c.close(fd);
    return ipcRpc(fd, request);
}

pub export fn account_envelope_valid(value: ?*const c.DtobValue) c_int {
    const v = value orelse return 0;
    if (v.code != c.DTOB_OPEN_KV or v.num_elements > 24) return 0;
    if (v.num_elements > 0 and v.elements == null) return 0;

    var i: usize = 0;
    while (i < v.num_elements) : (i += 1) {
        if (v.elements[i].kind != c.DTOB_KV) return 0;
        const pair = &v.elements[i].data.kv;
        if (pair.key_len > 0) {
            if (pair.key == null) return 0;
            if (c.memchr(pair.key, 0, pair.key_len) != null) return 0;
        }
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = &v.elements[j].data.kv;
            if (pair.key_len == other.key_len) {
                if (pair.key_len == 0 or c.memcmp(pair.key, other.key, pair.key_len) == 0) {
                    return 0;
                }
            }
        }
    }
    return 1;
}

pub export fn account_put(value: ?*c.DtobValue, key: [*c]const u8, replacement: ?*c.DtobValue) void {
    const v = value orelse return;
    if (key == null) return;
    const key_len = c.strlen(key);
    var i: usize = 0;
    while (i < v.num_elements) : (i += 1) {
        if (v.elements[i].kind == c.DTOB_KV) {
            const pair = &v.elements[i].data.kv;
            if (pair.key_len == key_len and
                (key_len == 0 or (pair.key != null and c.memcmp(pair.key, key, key_len) == 0)))
            {
                c.dtob_free(pair.value);
                pair.value = replacement;
                return;
            }
        }
    }
    c.dtob_kvset_put(v, key, replacement);
}

pub export fn account_lock(
    lt: ?*c.LockTable,
    agent: [*c]const u8,
    path: [*c]const u8,
    range: [*c]c.AccountRange,
    author: [*c]const u8,
) c_int {
    if (range == null) return -1;
    const id = c.lock_acquire(
        lt,
        agent,
        path,
        @intCast(range.*.start),
        @intCast(range.*.length),
        range.*.line_start,
        range.*.line_end,
    );
    const lock = c.lock_find(lt, id);
    if (lock != null) {
        lock.*.ttl_seconds = 0; // Rust owns turn and monotonic lease policy.
        const dst: *[@sizeOf(@TypeOf(lock.*.display_agent))]u8 = @ptrCast(&lock.*.display_agent);
        rt.copyStrZ(dst, rt.cstrSlice(author));
    }
    return id;
}

pub export fn account_lock_get(lt: ?*c.LockTable, id: c_int, range: [*c]c.AccountRange) c_int {
    if (range == null) return 0;
    const lock = c.lock_find(lt, id);
    if (lock == null) return 0;
    range.* = .{
        .start = @intCast(lock.*.byte_start),
        .length = lock.*.length,
        .line_start = lock.*.line_start,
        .line_end = lock.*.line_end,
    };
    return 1;
}

pub export fn account_unlock(lt: ?*c.LockTable, id: c_int) void {
    c.lock_release_id(lt, id);
}

pub export fn account_blocker(
    lt: ?*c.LockTable,
    agent: [*c]const u8,
    path: [*c]const u8,
    range: [*c]c.AccountRange,
    owner: [*c]u8,
) c_int {
    if (range == null) return 0;
    const lock = c.lock_blocker(lt, agent, path, @intCast(range.*.start), @intCast(range.*.length));
    if (lock == null) return 0;
    if (owner != null) {
        _ = c.memcpy(owner, &lock.*.agent, @sizeOf(@TypeOf(lock.*.agent)));
    }
    range.* = .{
        .start = @intCast(lock.*.byte_start),
        .length = lock.*.length,
        .line_start = lock.*.line_start,
        .line_end = lock.*.line_end,
    };
    return lock.*.id;
}

pub export fn account_adjust(
    lt: ?*c.LockTable,
    id: c_int,
    path: [*c]const u8,
    size: usize,
    lines: i64,
) void {
    const lock = c.lock_find(lt, id);
    if (lock == null) return;
    const end = lock.*.line_end;
    const byte_delta: isize = @as(isize, @bitCast(size)) -% @as(isize, @bitCast(lock.*.length));
    c.lock_adjust(lt, path, lock.*.byte_start, byte_delta);
    c.lock_adjust_lines(lt, path, end, @intCast(lines));
    lock.*.length = size;
    if (lock.*.line_end < lock.*.line_start) lock.*.line_end = lock.*.line_start;
}

pub export fn account_random(bytes: [*c]u8, size: usize) c_int {
    if (size == 0) return 0;
    if (bytes == null) return -1;

    if (builtin.os.tag == .macos and @hasDecl(c, "arc4random_buf")) {
        c.arc4random_buf(bytes, size);
        return 0;
    }

    if (builtin.os.tag == .linux and @hasDecl(c, "getrandom")) {
        var pos: usize = 0;
        var use_urandom = false;
        while (pos < size) {
            const n = c.getrandom(bytes + pos, size - pos, 0);
            if (n < 0) {
                const err = rt.errnoVal();
                if (err == c.EINTR) continue;
                if (err == c.ENOSYS) {
                    use_urandom = true;
                    break;
                }
                return -1;
            }
            if (n == 0) break;
            pos += @intCast(n);
        }
        if (!use_urandom) return if (pos == size) 0 else -1;
    }

    const fd = c.open("/dev/urandom", c.O_RDONLY);
    if (fd < 0) return -1;
    defer _ = c.close(fd);
    return if (readExactFd(fd, bytes[0..size])) 0 else -1;
}
