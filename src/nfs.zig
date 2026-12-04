//! Loopback NFSv3 view of a directory, embedded in the alock daemon.
//!
//! An agent works inside a mount of this server instead of the real directory. The
//! server speaks MOUNT v3 and NFS v3 on one loopback TCP port per agent, so
//! `mount_nfs` needs no rpcbind and no root:
//!
//!   mount_nfs -o vers=3,tcp,port=P,mountport=P,locallocks,noresvport,actimeo=0,sync \
//!             localhost:/ <mountpoint>
//!
//! The byte-range lock table (lock.zig) is the write gate, and the agent is the
//! bridge session the export was opened for. Locking is implicit: the agent
//! edits as it would anywhere and never asks for a lock.
//!   * writes go to an in-memory shadow of the file and are checked when they
//!     arrive: the shadow is diffed against the snapshot it started from (the
//!     unchanged prefix and suffix trimmed, as alock's splice trimming does) and
//!     the changed bytes are locked for the agent; if another agent holds any
//!     of them the write fails with EACCES and the real file is untouched;
//!   * an accepted change is written through, and the lock grows or shrinks
//!     with it and the locks behind it shift (lock_splice_applied);
//!   * reads and writes inside a lock keep it alive (lock_touch);
//!   * a new file is claimed whole (to end of file from 0) by its creator;
//!   * deleting a file, or renaming it away, needs all of it; renaming a file
//!     over another (an atomic save) is an edit of the file it replaces;
//!   * mkdir and rmdir of an empty directory are allowed; renaming a
//!     directory, hard links, symlinks and device files are refused.
//! Writes are answered FILE_SYNC and validated at WRITE time: with UNSTABLE
//! writes the macOS client reports a rejected COMMIT to nobody, and the mount
//! uses `sync` so that a refusal fails write(2) itself, not a close(2) that
//! shells and many languages never check. A rewrite streams in as chunks, so
//! each write is judged by where the shadow first diverges from its snapshot
//! (divergenceAllowed) and published only once it is a complete valid edit.
//!
//! The daemon polls this module's descriptors in its own loop: no threads.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;

// ── NFS3 / RPC constants ──
const PROG_NFS: u32 = 100003;
const PROG_MOUNT: u32 = 100005;
const NFS3_OK: u32 = 0;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_NOTEMPTY: u32 = 66;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_ROFS: u32 = 30;
const NFS3ERR_NAMETOOLONG: u32 = 63;
const NFS3ERR_STALE: u32 = 70;

const FH_MAGIC: u64 = 0x786f736b756c0001; // "xoskul" v1
const MAX_MSG = 4 * 1024 * 1024;
const OUT_CAP = 2 * 1024 * 1024 + 4096;

// ── XDR ──
const Out = struct {
    buf: []u8,
    len: usize = 0,
    overflow: bool = false,

    fn u32_(self: *Out, v: u32) void {
        if (self.overflow or self.len + 4 > self.buf.len) {
            self.overflow = true;
            return;
        }
        std.mem.writeInt(u32, self.buf[self.len..][0..4], v, .big);
        self.len += 4;
    }
    fn u64_(self: *Out, v: u64) void {
        if (self.overflow or self.len + 8 > self.buf.len) {
            self.overflow = true;
            return;
        }
        std.mem.writeInt(u64, self.buf[self.len..][0..8], v, .big);
        self.len += 8;
    }
    fn boolean(self: *Out, v: bool) void {
        self.u32_(if (v) 1 else 0);
    }
    fn fixed(self: *Out, data: []const u8) void {
        const pad = (4 - data.len % 4) % 4;
        if (self.overflow or data.len > self.buf.len or self.len + data.len + pad > self.buf.len) {
            self.overflow = true;
            return;
        }
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
        @memset(self.buf[self.len..][0..pad], 0);
        self.len += pad;
    }
    fn opaque_(self: *Out, data: []const u8) void {
        self.u32_(@intCast(data.len));
        self.fixed(data);
    }
};

const Reader = struct {
    buf: []const u8,
    pos: usize = 0,
    bad: bool = false,

    fn u32_(self: *Reader) u32 {
        if (self.pos + 4 > self.buf.len) {
            self.bad = true;
            return 0;
        }
        const v = std.mem.readInt(u32, self.buf[self.pos..][0..4], .big);
        self.pos += 4;
        return v;
    }
    fn u64_(self: *Reader) u64 {
        if (self.pos + 8 > self.buf.len) {
            self.bad = true;
            return 0;
        }
        const v = std.mem.readInt(u64, self.buf[self.pos..][0..8], .big);
        self.pos += 8;
        return v;
    }
    fn opaque_(self: *Reader) []const u8 {
        const n: usize = self.u32_();
        if (self.bad or self.pos + n > self.buf.len) {
            self.bad = true;
            return &.{};
        }
        const s = self.buf[self.pos..][0..n];
        self.pos += n + (4 - n % 4) % 4;
        if (self.pos > self.buf.len) self.bad = true;
        return s;
    }
};

// ── exports: one per agent ──
//
// Everything below works on the export being served, `ex`; the poll loop sets
// it before it handles a connection. The daemon is single-threaded, so one
// global pointer is enough and keeps every procedure's signature plain.

const MAX_REL = 512;
const MAX_EXPORTS = 8;
const MAX_CONNS = 8;
const MAX_SHADOW_BYTES = 64 * 1024 * 1024;

const Conn = struct {
    fd: c_int = -1,
    rx: []u8 = &.{},
    rx_len: usize = 0,
    msg: []u8 = &.{},
    msg_len: usize = 0,
};

pub const RemoteHooks = struct {
    ctx: *anyopaque,
    takeLock: *const fn (ctx: *anyopaque, rel: []const u8, start: u64, length: u64) bool,
    claimWhole: *const fn (ctx: *anyopaque, rel: []const u8) bool,
    releaseLocks: *const fn (ctx: *anyopaque, rel: []const u8) void,
    touchLocks: *const fn (ctx: *anyopaque, rel: []const u8) void,
    pushFile: *const fn (ctx: *anyopaque, rel: []const u8, data: []const u8, mode: u32) bool,
    deleteFile: *const fn (ctx: *anyopaque, rel: []const u8) bool,
    syncFile: *const fn (ctx: *anyopaque, rel: []const u8, abs_path: [:0]const u8) void,
};

const Export = struct {
    in_use: bool = false,
    session: [129]u8 = @splat(0), // NUL-terminated: it is the lock owner's name
    session_len: usize = 0,
    root: [1024]u8 = undefined,
    root_len: usize = 0,
    listen_fd: c_int = -1,
    port: u16 = 0,
    remote: ?RemoteHooks = null,
    ino_map: std.AutoHashMapUnmanaged(u64, []u8) = .empty,
    shadows: [64]Shadow = @splat(.{}),
    conns: [MAX_CONNS]Conn = @splat(.{}),
};

var exports: [MAX_EXPORTS]Export = @splat(.{});
var ex: *Export = &exports[0];
var lock_table: ?*c.LockTable = null;

fn registerPath(ino: u64, rel: []const u8) void {
    if (ino == 0) return;
    const gop = ex.ino_map.getOrPut(rt.allocator, ino) catch return;
    if (gop.found_existing) {
        if (std.mem.eql(u8, gop.value_ptr.*, rel)) return;
        const copy = rt.allocator.dupe(u8, rel) catch return;
        rt.allocator.free(gop.value_ptr.*);
        gop.value_ptr.* = copy;
        return;
    }
    const copy = rt.allocator.dupe(u8, rel) catch {
        _ = ex.ino_map.remove(ino);
        return;
    };
    gop.value_ptr.* = copy;
}

fn pathForIno(ino: u64) ?[]const u8 {
    if (ino == 0) return null;
    return ex.ino_map.get(ino);
}

fn fhBytes(ino: u64) [16]u8 {
    var h: [16]u8 = undefined;
    std.mem.writeInt(u64, h[0..8], ino, .big);
    std.mem.writeInt(u64, h[8..16], FH_MAGIC, .big);
    return h;
}

fn readFh(r: *Reader) ?[]const u8 {
    const h = r.opaque_();
    if (r.bad or h.len != 16) return null;
    if (std.mem.readInt(u64, h[8..16], .big) != FH_MAGIC) return null;
    return pathForIno(std.mem.readInt(u64, h[0..8], .big));
}

fn validName(name: []const u8, allow_dots: bool) bool {
    if (name.len == 0 or
        std.mem.indexOfScalar(u8, name, '/') != null or
        std.mem.indexOfScalar(u8, name, 0) != null)
        return false;
    if (!allow_dots and (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")))
        return false;
    return true;
}

fn fullPath(rel: []const u8, buf: *[4096]u8) ?[:0]const u8 {
    if (ex.root_len + 1 + rel.len + 1 > buf.len) return null;
    @memcpy(buf[0..ex.root_len], ex.root[0..ex.root_len]);
    var n = ex.root_len;
    if (rel.len > 0) {
        buf[n] = '/';
        n += 1;
        @memcpy(buf[n..][0..rel.len], rel);
        n += rel.len;
    }
    buf[n] = 0;
    return buf[0..n :0];
}

/// Resolve `rel` under `ex.root`, ensuring no intermediate component is a
/// symlink (so operations never escape `ex.root`). When `allow_final_symlink`
/// is false, an existing symlink at the final component is also rejected.
fn safePath(rel: []const u8, buf: *[4096]u8, allow_final_symlink: bool) ?[:0]const u8 {
    const full = fullPath(rel, buf) orelse return null;
    if (rel.len == 0) return full;
    var pos: usize = 0;
    while (pos < rel.len) {
        const slash = std.mem.indexOfScalarPos(u8, rel, pos, '/');
        const end = slash orelse rel.len;
        const seg = rel[pos..end];
        if (!validName(seg, false)) return null;
        if (slash) |s| {
            const cut = ex.root_len + 1 + s;
            buf[cut] = 0;
            var st: c.struct_stat = undefined;
            const ok = c.lstat(@ptrCast(buf), &st) == 0 and isDir(&st);
            buf[cut] = '/';
            if (!ok) return null;
            pos = s + 1;
        } else break;
    }
    if (!allow_final_symlink) {
        var st: c.struct_stat = undefined;
        if (c.lstat(full.ptr, &st) == 0 and isLnk(&st)) return null;
    }
    return full;
}

fn linkStaysInRoot(rel: []const u8, target: []const u8) bool {
    if (target.len == 0 or target[0] == '/') return false;
    var depth: usize = 0;
    const parent = parentRel(rel);
    if (parent.len > 0) {
        depth = 1;
        for (parent) |ch| {
            if (ch == '/') depth += 1;
        }
    }
    var it = std.mem.splitScalar(u8, target, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            if (depth == 0) return false;
            depth -= 1;
        } else {
            depth += 1;
        }
    }
    return true;
}

fn errnoToNfs(e: c_int) u32 {
    return switch (e) {
        c.ENOENT => NFS3ERR_NOENT,
        c.EACCES, c.EPERM, c.ELOOP => NFS3ERR_ACCES,
        c.ENOTDIR => NFS3ERR_NOTDIR,
        c.EISDIR => NFS3ERR_ISDIR,
        c.EINVAL => NFS3ERR_INVAL,
        c.ENAMETOOLONG => NFS3ERR_NAMETOOLONG,
        c.EEXIST => NFS3ERR_EXIST,
        c.ENOTEMPTY => NFS3ERR_NOTEMPTY,
        else => NFS3ERR_IO,
    };
}

// ── the write gate: this export's agent against the daemon's lock table ──
//
// A file can only be modified while its agent holds a lock on it. Writes never
// touch the real file: they go to an in-memory shadow of it. When a write
// arrives the shadow is diffed against the snapshot it started from, with the
// unchanged prefix and suffix trimmed (alock's splice trimming); the changed
// byte range of the original must lie inside a lock the agent holds, else the
// shadow is dropped and the real file is untouched.

fn sessionZ() [*:0]const u8 {
    return @ptrCast(&ex.session);
}

// Locking is implicit: the agent never asks. A change takes a lock on exactly
// the bytes it changed, as it lands, and fails only where another agent holds
// a lock. A file the agent creates is claimed whole; deleting or renaming a
// file claims it whole first.

fn isGitMeta(rel: []const u8) bool {
    return std.mem.eql(u8, rel, ".git") or std.mem.startsWith(u8, rel, ".git/");
}

/// Does another agent's lock touch [p, e]?
fn heldByOther(rel: []const u8, p: u64, e: u64) bool {
    if (ex.remote != null) return false; // remote mode enforces conflicts atomically on takeLock
    const lt = lock_table orelse return false;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return true;
    return c.lock_conflict(lt, sessionZ(), path.ptr, @intCast(p), @intCast(e - p)) != 0;
}

/// Take [p, e) for the agent (it coalesces with the agent's touching locks).
fn takeLock(rel: []const u8, p: u64, e: u64) bool {
    if (ex.remote) |rem| return rem.takeLock(rem.ctx, rel, p, e - p);
    const lt = lock_table orelse return false;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return false;
    var id: c_int = -1;
    var blocker: c_int = -1;
    return c.lock_request(lt, sessionZ(), path.ptr, c.LOCK_REQ_BYTES, p, e - p, 0, &id, &blocker) == c.LOCK_OK;
}

/// Claim a whole file (to end of file from 0) for the agent.
fn claimWhole(rel: []const u8) bool {
    if (ex.remote) |rem| return rem.claimWhole(rem.ctx, rel);
    const lt = lock_table orelse return false;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return false;
    var id: c_int = -1;
    var blocker: c_int = -1;
    return c.lock_request(lt, sessionZ(), path.ptr, c.LOCK_REQ_TO_EOF, 0, 0, 0, &id, &blocker) == c.LOCK_OK;
}

fn ownsWhole(rel: []const u8) bool {
    if (ex.remote != null) return false;
    const lt = lock_table orelse return false;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return false;
    return c.lock_owns_whole(lt, sessionZ(), path.ptr) != 0;
}

fn refreshInode(rel: []const u8) void {
    if (ex.remote != null) return;
    const lt = lock_table orelse return;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return;
    c.lock_refresh_inode(lt, sessionZ(), path.ptr);
}

fn releaseLocks(rel: []const u8) void {
    if (ex.remote) |rem| {
        rem.releaseLocks(rem.ctx, rel);
        return;
    }
    const lt = lock_table orelse return;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return;
    _ = c.lock_release_strict(lt, sessionZ(), path.ptr);
}

/// Is [p, e) inside one of the agent's locks? An empty range (a pure insertion
/// at p) is inside a lock that contains the point p, ends included.
fn covered(rel: []const u8, p: u64, e: u64) bool {
    if (ex.remote != null) return false; // remote mode verifies & acquires directly on takeLock
    const lt = lock_table orelse return false;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return false;
    return c.lock_covers(lt, sessionZ(), path.ptr, @intCast(p), @intCast(e - p), null) != 0;
}

/// File activity inside [start, start + length] keeps the agent's locks alive.
fn touchLocks(rel: []const u8, start: u64, length: u64) void {
    if (ex.remote) |rem| {
        rem.touchLocks(rem.ctx, rel);
        return;
    }
    const lt = lock_table orelse return;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return;
    _ = c.lock_touch(lt, sessionZ(), path.ptr, @intCast(start), @intCast(length));
}

const Shadow = struct {
    used: bool = false,
    rel: [MAX_REL]u8 = undefined,
    rel_len: usize = 0,
    base: []u8 = &.{}, // the file as it was when the shadow opened
    data: []u8 = &.{}, // current content is data[0..len]; data.len is capacity
    len: usize = 0,
    mtime_s: i64 = 0,
    mtime_ns: i64 = 0,
    last_ms: i64 = 0, // monotonic time of the last modification
    /// data[0..agree] is known to equal base[0..agree]. Writes lower it, the
    /// divergence check raises it, so a streamed rewrite costs one pass.
    agree: usize = 0,
    /// The file was cut shorter (a rewrite: truncate, then write it all
    /// again). Until it settles, what has arrived is only a prefix of the new
    /// content, so its diff is not yet the edit.
    truncated: bool = false,
};

/// shadowPublish result: the change is not (yet) a complete valid edit, keep
/// the shadow and wait for more writes.
const DEFER: u32 = 0xFFFFFFFF;
var write_verf: [8]u8 = @splat(0);
/// Publish at every WRITE and answer FILE_SYNC, so a rejection rides the
/// WRITE reply. With UNSTABLE writes the macOS client reports a rejected
/// COMMIT to nobody: the file stays intact but the application believes its
/// save succeeded.
const force_sync: bool = true;

fn shadowFind(rel: []const u8) ?*Shadow {
    for (&ex.shadows) |*s| {
        if (s.used and std.mem.eql(u8, s.rel[0..s.rel_len], rel)) return s;
    }
    return null;
}

fn shadowFree(s: *Shadow) void {
    if (s.base.len > 0) rt.allocator.free(s.base);
    if (s.data.len > 0) rt.allocator.free(s.data);
    s.* = .{};
}

fn shadowTouch(s: *Shadow) void {
    var ts: c.struct_timespec = undefined;
    _ = c.clock_gettime(c.CLOCK_REALTIME, &ts);
    s.mtime_s = @intCast(ts.tv_sec);
    s.mtime_ns = @intCast(ts.tv_nsec);
    s.last_ms = rt.nowMs();
}

const QUIET_MS = 250;

fn anyShadow() bool {
    for (&exports) |*e| {
        if (!e.in_use) continue;
        for (&e.shadows) |*s| if (s.used) return true;
    }
    return false;
}

/// Publish shadows nobody has written to for QUIET_MS: shrinking rewrites
/// (which never complete their snapshot length) and writers that vanished.
fn flushQuietShadows() void {
    const now = rt.nowMs();
    for (&exports) |*e| {
        if (!e.in_use) continue;
        ex = e;
        for (&e.shadows) |*s| {
            if (s.used and now - s.last_ms >= QUIET_MS) _ = shadowPublish(s, true, true);
        }
    }
}

fn preadAll(fd: c_int, dst: []u8) bool {
    var got: usize = 0;
    while (got < dst.len) {
        const n = c.pread(fd, dst[got..].ptr, dst.len - got, @intCast(got));
        if (n <= 0) return false;
        got += @intCast(n);
    }
    return true;
}

fn readRegularFd(fd: c_int, st_out: ?*c.struct_stat) ?[]u8 {
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or !isReg(&st)) return null;
    const size: usize = @intCast(st.st_size);
    if (size > MAX_SHADOW_BYTES) return null;
    const buf = rt.allocator.alloc(u8, size) catch return null;
    if (!preadAll(fd, buf)) {
        rt.allocator.free(buf);
        return null;
    }
    if (st_out) |out| out.* = st;
    return buf;
}

fn diffTrim(a: []const u8, b: []const u8) struct { p: usize, suf: usize } {
    const minl = @min(a.len, b.len);
    var p: usize = 0;
    while (p < minl and a[p] == b[p]) p += 1;
    var suf: usize = 0;
    while (suf < minl - p and a[a.len - 1 - suf] == b[b.len - 1 - suf]) suf += 1;
    return .{ .p = p, .suf = suf };
}

fn shadowOpen(rel: []const u8) ?*Shadow {
    if (shadowFind(rel)) |s| return s;
    if (rel.len > MAX_REL) return null;
    if (ex.remote != null and isGitMeta(rel)) return null;
    var pb: [4096]u8 = undefined;
    const path = safePath(rel, &pb, false) orelse return null;
    if (ex.remote) |rem| rem.syncFile(rem.ctx, rel, path);
    const fd = c.open(path.ptr, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) return null;
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    const base = readRegularFd(fd, &st) orelse return null;
    const data = rt.allocator.alloc(u8, @max(base.len * 2, 4096)) catch {
        rt.allocator.free(base);
        return null;
    };
    @memcpy(data[0..base.len], base);
    for (&ex.shadows) |*s| {
        if (s.used) continue;
        s.* = .{ .used = true, .rel_len = rel.len, .base = base, .data = data, .len = base.len, .agree = base.len };
        @memcpy(s.rel[0..rel.len], rel);
        s.mtime_s = @intCast(statMtime(&st).tv_sec);
        s.mtime_ns = @intCast(statMtime(&st).tv_nsec);
        s.last_ms = rt.nowMs();
        return s;
    }
    rt.allocator.free(base);
    rt.allocator.free(data);
    return null;
}

fn shadowGrow(s: *Shadow, need: usize) bool {
    if (need > MAX_SHADOW_BYTES) return false;
    if (need <= s.data.len) return true;
    const bigger = rt.allocator.alloc(u8, @max(need, s.data.len * 2)) catch return false;
    @memcpy(bigger[0..s.len], s.data[0..s.len]);
    rt.allocator.free(s.data);
    s.data = bigger;
    return true;
}

fn shadowWrite(s: *Shadow, off: u64, bytes: []const u8) bool {
    if (off > MAX_SHADOW_BYTES) return false;
    const o: usize = @intCast(off);
    const end = o + bytes.len;
    if (!shadowGrow(s, end)) return false;
    if (o > s.len) @memset(s.data[s.len..o], 0);
    @memcpy(s.data[o..end], bytes);
    if (end > s.len) s.len = end;
    s.agree = @min(s.agree, o);
    return true;
}

fn shadowTruncate(s: *Shadow, n: u64) bool {
    if (n > MAX_SHADOW_BYTES) return false;
    const len: usize = @intCast(n);
    if (!shadowGrow(s, len)) return false;
    if (len > s.len) @memset(s.data[s.len..len], 0);
    if (len < s.len) s.truncated = true;
    s.len = len;
    s.agree = @min(s.agree, len);
    return true;
}

fn pwriteAll(fd: c_int, bytes: []const u8, offset: usize) bool {
    var at: usize = 0;
    while (at < bytes.len) {
        const n = c.pwrite(fd, bytes[at..].ptr, bytes.len - at, @intCast(offset + at));
        if (n <= 0) return false;
        at += @intCast(n);
    }
    return true;
}

/// Early check on a shadow that may still be streaming in: reject immediately
/// if the first divergence lies in another agent's lock, OR if the bytes
/// written so far have already reached past/into another agent's lock and
/// overwritten it (without false positives on partial chunked rewrites).
fn divergenceAllowed(s: *Shadow) bool {
    const limit = @min(s.len, s.base.len);
    var a = s.agree;
    while (a < limit and s.data[a] == s.base[a]) a += 1;
    s.agree = a;
    if (a == s.len) return true; // still only a prefix of the snapshot
    var rel_buf: [MAX_REL]u8 = undefined;
    @memcpy(rel_buf[0..s.rel_len], s.rel[0..s.rel_len]);
    const rel = rel_buf[0..s.rel_len];
    if (heldByOther(rel, a, a)) return false;

    const lt = lock_table orelse return true;
    var pb: [4096]u8 = undefined;
    const path = fullPath(rel, &pb) orelse return false;
    const base = s.base;
    const data = s.data[0..s.len];
    var suf: usize = 0;
    while (suf < limit - a and base[base.len - 1 - suf] == data[data.len - 1 - suf]) suf += 1;
    const e = base.len - suf;

    for (&lt.entries) |*l| {
        if (l.active == 0) continue;
        if (c.strcmp(&l.agent, sessionZ()) == 0) continue;
        if (c.lock_matches_file(l, path.ptr) == 0) continue;
        const bs: usize = @intCast(@max(@as(c.off_t, 0), l.byte_start));
        const be: usize = if (l.to_eof != 0) base.len else @min(base.len, bs + l.length);
        // Post-lock suffix already matches the end of what was written, yet
        // the trimmed diff [a, e] touches [bs, be].
        if (be < base.len and base.len - be >= 2 and suf >= base.len - be and a <= be and bs <= e)
            return false;
        // Lock sits at/near EOF: check if an untouched pre-lock anchor from
        // base[k..bs] (strictly after `a`) already landed in data followed by
        // bytes that overwrite base[bs..be].
        if (base.len - be <= 1 and be > bs and a < bs and bs - a >= 2) {
            var k = bs;
            if (k > a and base[k - 1] == '\n') k -= 1;
            while (k > a and bs - k < 16 and base[k - 1] != '\n') k -= 1;
            if (k > a and bs - k < 16 and base[k - 1] == '\n') k -= 1;
            const anchor = base[k..bs];
            if (anchor.len >= 2) {
                if (std.mem.lastIndexOf(u8, data[a..], anchor)) |pos| {
                    const lock_off = a + pos + anchor.len;
                    const lock_len = be - bs;
                    if (data.len >= lock_off + lock_len and
                        !std.mem.eql(u8, data[lock_off..][0..lock_len], base[bs..be]))
                        return false;
                }
            }
        }
    }
    return true;
}

/// Diff the shadow against its snapshot and write the change through, taking
/// a lock on the changed bytes for the agent if it has none there yet.
/// Re-reads the current file on disk so concurrent edits by other agents on
/// disjoint byte ranges are preserved (rebased) instead of clobbered, and
/// overlapping concurrent edits are rejected with NFS3ERR_ACCES.
///   * `may_lock` false: the shadow may be a partial rewrite, whose diff is not
///     the edit yet, so a change outside the agent's locks is kept for later
///     (DEFER) instead of locked;
///   * otherwise the changed bytes are locked (or found already held by the
///     agent) and published, or, if another agent holds any of them, the
///     shadow is dropped and the real file is untouched (NFS3ERR_ACCES).
/// After a non-DEFER result the shadow is gone.
fn shadowPublish(s: *Shadow, final: bool, may_lock: bool) u32 {
    var rel_buf: [MAX_REL]u8 = undefined;
    @memcpy(rel_buf[0..s.rel_len], s.rel[0..s.rel_len]);
    const rel = rel_buf[0..s.rel_len];
    const base = s.base;
    const data = s.data[0..s.len];
    const d = diffTrim(base, data);
    if (base.len == data.len and d.p == base.len) {
        shadowFree(s);
        return NFS3_OK;
    }
    const p = d.p;
    const e = base.len - d.suf; // original bytes [p, e) were replaced or removed
    const rep = data[p .. data.len - d.suf];

    var pb: [4096]u8 = undefined;
    const path = safePath(rel, &pb, false) orelse {
        shadowFree(s);
        return NFS3ERR_ACCES;
    };
    // In remote-backed sesh mode, local repo files are write-capped (a-w); temporarily lift u+w for our locked write.
    var prev_st: c.struct_stat = undefined;
    var restored_ro = false;
    var orig_mode: c.mode_t = 0o644;
    if (ex.remote != null and c.lstat(path.ptr, &prev_st) == 0 and isReg(&prev_st)) {
        orig_mode = @intCast(prev_st.st_mode & 0o777);
        if ((orig_mode & 0o200) == 0) {
            _ = c.chmod(path.ptr, orig_mode | 0o200);
            restored_ro = true;
        }
    }
    defer if (restored_ro) {
        _ = c.chmod(path.ptr, orig_mode);
    };

    const fd = c.open(path.ptr, c.O_RDWR | c.O_NOFOLLOW);
    if (fd < 0) {
        shadowFree(s);
        return errnoToNfs(rt.errnoVal());
    }
    defer _ = c.close(fd);
    const disk = readRegularFd(fd, null) orelse {
        shadowFree(s);
        return NFS3ERR_IO;
    };
    defer rt.allocator.free(disk);

    var wp: usize = p;
    var we: usize = e;
    const changed_on_disk = !std.mem.eql(u8, disk, base);
    if (changed_on_disk) {
        const dd = diffTrim(base, disk);
        const de = base.len - dd.suf;
        if (e <= dd.p) {
            wp = p;
            we = e;
        } else if (de <= p) {
            const delta: isize = @as(isize, @intCast(disk.len)) - @as(isize, @intCast(base.len));
            const wp_i = @as(isize, @intCast(p)) + delta;
            const we_i = @as(isize, @intCast(e)) + delta;
            if (wp_i < 0 or we_i < wp_i or @as(usize, @intCast(we_i)) > disk.len or
                !std.mem.eql(u8, disk[@intCast(wp_i)..@intCast(we_i)], base[p..e]))
            {
                shadowFree(s);
                return NFS3ERR_ACCES;
            }
            wp = @intCast(wp_i);
            we = @intCast(we_i);
        } else {
            shadowFree(s);
            return NFS3ERR_ACCES;
        }
    }

    if (!covered(rel, wp, we)) {
        if (!may_lock and !final) return DEFER;
        if (!takeLock(rel, wp, we)) {
            shadowFree(s);
            return NFS3ERR_ACCES;
        }
    }

    // Push updated bytes to remote sesh overlay BEFORE writing locally (if push fails, file stays untouched).
    if (ex.remote) |rem| {
        const push_mode: u32 = @intCast((orig_mode | 0o200) & 0o777);
        const pushed = if (!changed_on_disk)
            rem.pushFile(rem.ctx, rel, data, push_mode)
        else blk: {
            const tail = disk[we..];
            const merged = rt.allocator.alloc(u8, wp + rep.len + tail.len) catch break :blk false;
            defer rt.allocator.free(merged);
            @memcpy(merged[0..wp], disk[0..wp]);
            @memcpy(merged[wp .. wp + rep.len], rep);
            @memcpy(merged[wp + rep.len ..], tail);
            break :blk rem.pushFile(rem.ctx, rel, merged, push_mode);
        };
        if (!pushed) {
            shadowFree(s);
            return NFS3ERR_IO;
        }
    }

    const ok = if (!changed_on_disk)
        pwriteAll(fd, data[p..], p) and c.ftruncate(fd, @intCast(data.len)) == 0
    else blk: {
        const tail = disk[we..];
        break :blk pwriteAll(fd, rep, wp) and pwriteAll(fd, tail, wp + rep.len) and
            c.ftruncate(fd, @intCast(wp + rep.len + tail.len)) == 0;
    };
    if (!ok) {
        shadowFree(s);
        return NFS3ERR_IO;
    }
    _ = c.fsync(fd);
    if (lock_table) |lt| c.lock_splice_applied(lt, sessionZ(), path.ptr, @intCast(wp), @intCast(we - wp), @intCast(rep.len));
    shadowFree(s);
    return NFS3_OK;
}

fn statAtime(st: *const c.struct_stat) c.struct_timespec {
    return if (@hasField(c.struct_stat, "st_atimespec")) st.st_atimespec else st.st_atim;
}
fn statMtime(st: *const c.struct_stat) c.struct_timespec {
    return if (@hasField(c.struct_stat, "st_mtimespec")) st.st_mtimespec else st.st_mtim;
}
fn statCtime(st: *const c.struct_stat) c.struct_timespec {
    return if (@hasField(c.struct_stat, "st_ctimespec")) st.st_ctimespec else st.st_ctim;
}
fn setStatMtimeCtime(st: *c.struct_stat, sec: i64, nsec: i64) void {
    const ts: c.struct_timespec = .{ .tv_sec = @intCast(sec), .tv_nsec = @intCast(nsec) };
    if (@hasField(c.struct_stat, "st_mtimespec")) {
        st.st_mtimespec = ts;
        st.st_ctimespec = ts;
    } else {
        st.st_mtim = ts;
        st.st_ctim = ts;
    }
}

fn lstatRel(rel: []const u8, st: *c.struct_stat) bool {
    var pb: [4096]u8 = undefined;
    const p = safePath(rel, &pb, true) orelse return false;
    if (c.lstat(p.ptr, st) != 0) return false;
    // the client must see its own pending writes
    if (shadowFind(rel)) |s| {
        st.st_size = @intCast(s.len);
        setStatMtimeCtime(st, s.mtime_s, s.mtime_ns);
    }
    return true;
}

// ── attributes ──
fn putFattr(o: *Out, st: *const c.struct_stat) void {
    const mode: u32 = st.st_mode;
    const ftype: u32 = switch (mode & 0o170000) {
        0o100000 => 1,
        0o040000 => 2,
        0o060000 => 3,
        0o020000 => 4,
        0o120000 => 5,
        0o140000 => 6,
        0o010000 => 7,
        else => 1,
    };
    o.u32_(ftype);
    // In remote-backed sesh mode, write-capped (a-w) regular files appear writable through the NFS view.
    const exposed_mode: u32 = if (ex.remote != null and ftype == 1)
        (mode & 0o7777) | 0o200
    else
        mode & 0o7777;
    o.u32_(exposed_mode);
    o.u32_(@truncate(@as(u64, @intCast(st.st_nlink))));
    o.u32_(@as(u32, st.st_uid));
    o.u32_(@as(u32, st.st_gid));
    o.u64_(@intCast(st.st_size));
    o.u64_(@as(u64, @intCast(st.st_blocks)) * 512);
    const rdev: u32 = if (@sizeOf(@TypeOf(st.st_rdev)) == 4) @bitCast(st.st_rdev) else @truncate(@as(u64, @intCast(st.st_rdev)));
    o.u32_(rdev >> 24);
    o.u32_(rdev & 0xffffff);
    o.u64_(1); // fsid
    o.u64_(@as(u64, st.st_ino));
    const at = statAtime(st);
    const mt = statMtime(st);
    const ct = statCtime(st);
    o.u32_(@intCast(at.tv_sec));
    o.u32_(@intCast(at.tv_nsec));
    o.u32_(@intCast(mt.tv_sec));
    o.u32_(@intCast(mt.tv_nsec));
    o.u32_(@intCast(ct.tv_sec));
    o.u32_(@intCast(ct.tv_nsec));
}

fn putPostOp(o: *Out, rel: []const u8) void {
    var st: c.struct_stat = undefined;
    if (lstatRel(rel, &st)) {
        o.boolean(true);
        putFattr(o, &st);
    } else {
        o.boolean(false);
    }
}

fn isReg(st: *const c.struct_stat) bool {
    return (@as(u32, st.st_mode) & 0o170000) == 0o100000;
}

fn isDir(st: *const c.struct_stat) bool {
    return (@as(u32, st.st_mode) & 0o170000) == 0o040000;
}

fn isLnk(st: *const c.struct_stat) bool {
    return (@as(u32, st.st_mode) & 0o170000) == 0o120000;
}

// ── MOUNT v3 ──
fn mountProc(proc: u32, r: *Reader, o: *Out) bool {
    switch (proc) {
        0 => return true,
        1 => { // MNT
            _ = r.opaque_(); // every path maps to the export root here
            var st: c.struct_stat = undefined;
            if (!lstatRel("", &st)) {
                o.u32_(NFS3ERR_IO);
                return true;
            }
            registerPath(@as(u64, st.st_ino), "");
            o.u32_(0);
            o.opaque_(&fhBytes(@as(u64, st.st_ino)));
            o.u32_(1); // auth flavors
            o.u32_(1); // AUTH_SYS
            return true;
        },
        3 => return true, // UMNT
        5 => { // EXPORT
            o.boolean(true);
            o.opaque_("/");
            o.boolean(false); // no groups
            o.boolean(false); // no more exports
            return true;
        },
        else => return false,
    }
}

// ── NFS v3 ──
fn failAttr(o: *Out, status: u32) bool {
    o.u32_(status);
    o.boolean(false);
    return true;
}

fn failPostOp(o: *Out, status: u32, rel: []const u8) bool {
    o.u32_(status);
    putPostOp(o, rel);
    return true;
}

fn failWcc(o: *Out, status: u32) bool {
    o.u32_(status);
    o.boolean(false); // pre_op_attr
    o.boolean(false); // post_op_attr
    return true;
}

fn failCreate(o: *Out, status: u32) bool {
    o.u32_(status);
    for (0..4) |_| o.boolean(false);
    return true;
}

fn nfsProc(proc: u32, r: *Reader, o: *Out) bool {
    switch (proc) {
        0 => return true, // NULL
        1 => { // GETATTR
            const rel = readFh(r) orelse {
                o.u32_(NFS3ERR_STALE);
                return true;
            };
            var st: c.struct_stat = undefined;
            if (!lstatRel(rel, &st)) {
                o.u32_(if (rt.errnoVal() == c.ENOENT) NFS3ERR_STALE else NFS3ERR_IO);
                return true;
            }
            o.u32_(NFS3_OK);
            putFattr(o, &st);
            return true;
        },
        3 => return lookup(r, o),
        4 => { // ACCESS
            const rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
            const want = r.u32_();
            var st: c.struct_stat = undefined;
            if (!lstatRel(rel, &st)) return failAttr(o, NFS3ERR_STALE);
            var grant: u32 = 1 | 4 | 8;
            if (isDir(&st)) {
                grant |= 2 | 32 | 16;
            } else if (@as(u32, st.st_mode) & 0o111 != 0) {
                grant |= 32;
            }
            o.u32_(NFS3_OK);
            o.boolean(true);
            putFattr(o, &st);
            o.u32_(want & grant);
            return true;
        },
        5 => { // READLINK
            const rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
            var pb: [4096]u8 = undefined;
            const p = safePath(rel, &pb, true) orelse return failAttr(o, NFS3ERR_ACCES);
            var lb: [4096]u8 = undefined;
            const n = c.readlink(p.ptr, &lb, lb.len);
            if (n < 0) return failPostOp(o, errnoToNfs(rt.errnoVal()), rel);
            const target = lb[0..@intCast(n)];
            if (!linkStaysInRoot(rel, target)) return failPostOp(o, NFS3ERR_ACCES, rel);
            o.u32_(NFS3_OK);
            putPostOp(o, rel);
            o.opaque_(target);
            return true;
        },
        6 => return read(r, o),
        2 => return setattr(r, o),
        7 => return writeProc(r, o),
        8 => return create(r, o),
        21 => return commitProc(r, o),
        12 => return remove(r, o, false),
        13 => return remove(r, o, true),
        9 => return mkdirProc(r, o),
        10, 11 => return failCreate(o, NFS3ERR_ACCES), // SYMLINK, MKNOD
        14 => return renameProc(r, o),
        15 => { // LINK: two names for one file would split its locks
            o.u32_(NFS3ERR_ACCES);
            for (0..3) |_| o.boolean(false);
            return true;
        },
        16 => return readdir(r, o, false),
        17 => return readdir(r, o, true),
        18 => { // FSSTAT
            const rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
            var pb: [4096]u8 = undefined;
            const p = safePath(rel, &pb, true) orelse return failAttr(o, NFS3ERR_IO);
            var sv: c.struct_statvfs = undefined;
            if (c.statvfs(p.ptr, &sv) != 0) return failAttr(o, errnoToNfs(rt.errnoVal()));
            const fr: u64 = @intCast(sv.f_frsize);
            o.u32_(NFS3_OK);
            putPostOp(o, rel);
            o.u64_(@as(u64, sv.f_blocks) * fr);
            o.u64_(@as(u64, sv.f_bfree) * fr);
            o.u64_(@as(u64, sv.f_bavail) * fr);
            o.u64_(@as(u64, sv.f_files));
            o.u64_(@as(u64, sv.f_ffree));
            o.u64_(@as(u64, sv.f_favail));
            o.u32_(0);
            return true;
        },
        19 => { // FSINFO
            const rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
            o.u32_(NFS3_OK);
            putPostOp(o, rel);
            o.u32_(1048576); // rtmax
            o.u32_(65536); // rtpref
            o.u32_(4096); // rtmult
            o.u32_(1048576); // wtmax
            o.u32_(65536); // wtpref
            o.u32_(4096); // wtmult
            o.u32_(8192); // dtpref
            o.u64_(0x7fffffffffffffff); // maxfilesize
            o.u32_(1); // time_delta secs
            o.u32_(0);
            o.u32_(1 | 2 | 8); // LINK | SYMLINK | HOMOGENEOUS
            return true;
        },
        20 => { // PATHCONF
            const rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
            o.u32_(NFS3_OK);
            putPostOp(o, rel);
            o.u32_(32000); // linkmax
            o.u32_(255); // name_max
            o.boolean(true); // no_trunc
            o.boolean(true); // chown_restricted
            o.boolean(false); // case_insensitive
            o.boolean(true); // case_preserving
            return true;
        },
        else => return false,
    }
}

fn skipSattr(r: *Reader, mode: *?u32, size: *?u64) void {
    if (r.u32_() != 0) mode.* = r.u32_() & 0o7777;
    if (r.u32_() != 0) _ = r.u32_(); // uid
    if (r.u32_() != 0) _ = r.u32_(); // gid
    if (r.u32_() != 0) size.* = r.u64_();
    if (r.u32_() == 2) { // atime: set to client time
        _ = r.u32_();
        _ = r.u32_();
    }
    if (r.u32_() == 2) { // mtime
        _ = r.u32_();
        _ = r.u32_();
    }
}

fn setattr(r: *Reader, o: *Out) bool {
    const rel = readFh(r) orelse return failWcc(o, NFS3ERR_STALE);
    var mode: ?u32 = null;
    var size: ?u64 = null;
    skipSattr(r, &mode, &size);
    if (r.u32_() != 0) { // guard ctime
        _ = r.u32_();
        _ = r.u32_();
    }
    if (r.bad) return false;
    if (ex.remote != null and isGitMeta(rel)) return failWcc(o, NFS3ERR_ROFS);
    if (size) |n| {
        const s = shadowOpen(rel) orelse return failWcc(o, NFS3ERR_IO);
        if (!shadowTruncate(s, n)) return failWcc(o, NFS3ERR_IO);
        shadowTouch(s);
    }
    if (mode) |m| {
        var pb: [4096]u8 = undefined;
        const path = safePath(rel, &pb, false) orelse return failWcc(o, NFS3ERR_ACCES);
        var st: c.struct_stat = undefined;
        if (c.lstat(path.ptr, &st) != 0) return failWcc(o, errnoToNfs(rt.errnoVal()));
        if (!isDir(&st) and heldByOther(rel, 0, @intCast(@max(st.st_size, 0))))
            return failWcc(o, NFS3ERR_ACCES);
        const eff_mode: c.mode_t = if (ex.remote != null and !isDir(&st))
            @intCast((m & 0o777) & ~@as(u32, 0o222))
        else
            @intCast(m & 0o777);
        if (c.chmod(path.ptr, eff_mode) != 0)
            return failWcc(o, errnoToNfs(rt.errnoVal()));
    }
    o.u32_(NFS3_OK);
    o.boolean(false);
    putPostOp(o, rel);
    return true;
}

fn writeProc(r: *Reader, o: *Out) bool {
    const rel = readFh(r) orelse return failWcc(o, NFS3ERR_STALE);
    const offset = r.u64_();
    _ = r.u32_(); // count (the opaque below carries the same length)
    const stable = r.u32_();
    const data = r.opaque_();
    if (r.bad) return false;
    if (ex.remote != null and isGitMeta(rel)) return failWcc(o, NFS3ERR_ROFS);
    const s = shadowOpen(rel) orelse return failWcc(o, NFS3ERR_IO);
    if (!shadowWrite(s, offset, data)) return failWcc(o, NFS3ERR_IO);
    shadowTouch(s);
    touchLocks(rel, offset, data.len); // writing inside a lock keeps it alive
    if (!divergenceAllowed(s)) {
        shadowFree(s);
        return failWcc(o, NFS3ERR_ACCES);
    }
    const status = shadowPublish(s, false, !s.truncated);
    if (status != NFS3_OK and status != DEFER) return failWcc(o, status);
    o.u32_(NFS3_OK);
    o.boolean(false);
    putPostOp(o, rel);
    o.u32_(@intCast(data.len));
    o.u32_(if (force_sync and stable == 0) 2 else stable); // committed: FILE_SYNC
    o.fixed(&write_verf);
    return true;
}

fn commitProc(r: *Reader, o: *Out) bool {
    const rel = readFh(r) orelse return failWcc(o, NFS3ERR_STALE);
    _ = r.u64_(); // offset
    _ = r.u32_(); // count
    if (r.bad) return false;
    if (shadowFind(rel)) |s| {
        const status = shadowPublish(s, true, true);
        if (status != NFS3_OK) return failWcc(o, status);
    }
    o.u32_(NFS3_OK);
    o.boolean(false);
    putPostOp(o, rel);
    o.fixed(&write_verf);
    return true;
}

fn create(r: *Reader, o: *Out) bool {
    const dir_rel = readFh(r) orelse return failCreate(o, NFS3ERR_STALE);
    const name = r.opaque_();
    const how = r.u32_(); // 0 UNCHECKED, 1 GUARDED, 2 EXCLUSIVE
    var mode: ?u32 = null;
    var size: ?u64 = null;
    if (how == 2) {
        _ = r.u64_(); // createverf
    } else {
        skipSattr(r, &mode, &size);
    }
    if (r.bad) return false;
    if (!validName(name, false)) return failCreate(o, NFS3ERR_INVAL);
    var cb: [4096]u8 = undefined;
    const crel = childRel(dir_rel, name, &cb) orelse return failCreate(o, NFS3ERR_NAMETOOLONG);
    if (ex.remote != null and isGitMeta(crel)) return failCreate(o, NFS3ERR_ROFS);
    var pb: [4096]u8 = undefined;
    const path = safePath(crel, &pb, false) orelse return failCreate(o, NFS3ERR_ACCES);
    var existing: c.struct_stat = undefined;
    const is_new = c.lstat(path.ptr, &existing) != 0;
    if (is_new and !claimWhole(crel)) return failCreate(o, NFS3ERR_ACCES);
    var flags: c_int = c.O_WRONLY | c.O_CREAT | c.O_NOFOLLOW;
    if (how != 0) flags |= c.O_EXCL;
    const req_mode: u32 = (mode orelse 0o644) & 0o777;
    if (!is_new and ex.remote != null and isReg(&existing) and (existing.st_mode & 0o200) == 0) {
        _ = c.chmod(path.ptr, @intCast((existing.st_mode & 0o777) | 0o200));
    }
    const fd = c.open(path.ptr, flags, @as(c_uint, req_mode | 0o200));
    if (fd < 0) {
        const err = rt.errnoVal();
        if (is_new) releaseLocks(crel);
        return failCreate(o, errnoToNfs(err));
    }
    _ = c.close(fd);
    if (ex.remote) |rem| {
        const capped: c.mode_t = @intCast(req_mode & ~@as(u32, 0o222));
        _ = c.chmod(path.ptr, capped);
        if (is_new and !rem.pushFile(rem.ctx, crel, &.{}, req_mode)) {
            _ = c.unlink(path.ptr);
            releaseLocks(crel);
            return failCreate(o, NFS3ERR_IO);
        }
    }
    if (is_new) {
        refreshInode(crel);
    } else if (size) |n| {
        if (shadowOpen(crel)) |s| {
            if (shadowTruncate(s, n)) shadowTouch(s);
        }
    }
    return createdReply(o, crel, dir_rel);
}

/// The success reply of CREATE and MKDIR: the new object's handle and
/// attributes, then the directory's.
fn createdReply(o: *Out, rel: []const u8, dir_rel: []const u8) bool {
    var st: c.struct_stat = undefined;
    if (!lstatRel(rel, &st)) return failCreate(o, NFS3ERR_IO);
    registerPath(@as(u64, st.st_ino), rel);
    o.u32_(NFS3_OK);
    o.boolean(true);
    o.opaque_(&fhBytes(@as(u64, st.st_ino)));
    o.boolean(true);
    putFattr(o, &st);
    putWcc(o, dir_rel);
    return true;
}

fn putWcc(o: *Out, dir_rel: []const u8) void {
    o.boolean(false); // pre_op
    putPostOp(o, dir_rel);
}

/// diropargs3: a directory handle and a name in it, as a path under the root.
const Dirop = struct { dir: []const u8, rel: []const u8 };

fn readDirop(r: *Reader, buf: *[4096]u8, status: *u32) ?Dirop {
    const dir = readFh(r);
    const name = r.opaque_();
    if (r.bad) return null;
    const d = dir orelse {
        status.* = NFS3ERR_STALE;
        return null;
    };
    if (!validName(name, false)) {
        status.* = NFS3ERR_INVAL;
        return null;
    }
    const rel = childRel(d, name, buf) orelse {
        status.* = NFS3ERR_NAMETOOLONG;
        return null;
    };
    return .{ .dir = d, .rel = rel };
}

/// REMOVE and RMDIR. Deleting a file changes every byte of it, so it needs
/// the whole file: it fails where another agent holds any part. An empty
/// directory holds nothing, and rmdir(2) refuses one that is not empty.
fn remove(r: *Reader, o: *Out, dir: bool) bool {
    var cb: [4096]u8 = undefined;
    var status: u32 = NFS3ERR_INVAL;
    const d = readDirop(r, &cb, &status);
    if (r.bad) return false;
    const op = d orelse return failWcc(o, status);
    o.u32_(removeApply(op.rel, dir));
    putWcc(o, op.dir);
    return true;
}

fn removeApply(rel: []const u8, dir: bool) u32 {
    if (ex.remote != null and isGitMeta(rel)) return NFS3ERR_ROFS;
    var pb: [4096]u8 = undefined;
    const path = safePath(rel, &pb, !dir) orelse return NFS3ERR_ACCES;
    if (dir) return if (c.rmdir(path.ptr) != 0) errnoToNfs(rt.errnoVal()) else NFS3_OK;
    var st: c.struct_stat = undefined;
    if (c.lstat(path.ptr, &st) != 0) return errnoToNfs(rt.errnoVal());
    if (isDir(&st)) return NFS3ERR_ISDIR;
    const was_owned = ownsWhole(rel);
    if (!was_owned and !claimWhole(rel)) return NFS3ERR_ACCES;
    if (shadowFind(rel)) |s| shadowFree(s);
    const rc = c.unlink(path.ptr);
    const err = rt.errnoVal();
    if (rc == 0) {
        if (ex.remote) |rem| _ = rem.deleteFile(rem.ctx, rel);
        releaseLocks(rel);
        return NFS3_OK;
    }
    if (!was_owned) releaseLocks(rel);
    return errnoToNfs(err);
}

fn mkdirProc(r: *Reader, o: *Out) bool {
    var cb: [4096]u8 = undefined;
    var status: u32 = NFS3ERR_INVAL;
    const d = readDirop(r, &cb, &status);
    var mode: ?u32 = null;
    var size: ?u64 = null;
    skipSattr(r, &mode, &size);
    if (r.bad) return false;
    const op = d orelse return failCreate(o, status);
    if (ex.remote != null and isGitMeta(op.rel)) return failCreate(o, NFS3ERR_ROFS);
    var pb: [4096]u8 = undefined;
    const path = safePath(op.rel, &pb, false) orelse return failCreate(o, NFS3ERR_ACCES);
    if (c.mkdir(path.ptr, @intCast(mode orelse 0o755)) != 0) return failCreate(o, errnoToNfs(rt.errnoVal()));
    return createdReply(o, op.rel, op.dir);
}

fn renameProc(r: *Reader, o: *Out) bool {
    var fb: [4096]u8 = undefined;
    var tb: [4096]u8 = undefined;
    var fs: u32 = NFS3ERR_INVAL;
    var ts: u32 = NFS3ERR_INVAL;
    const from = readDirop(r, &fb, &fs);
    const to = readDirop(r, &tb, &ts);
    if (r.bad) return false;
    const f = from orelse return failCreate(o, fs);
    const t = to orelse return failCreate(o, ts);
    o.u32_(renameApply(f.rel, t.rel));
    putWcc(o, f.dir);
    putWcc(o, t.dir);
    return true;
}

/// RENAME of a file. The source loses its name, so it needs the whole source
/// like a delete does.
///   * to a new name: the destination is claimed whole and the file moves;
///   * over an existing file (an editor's atomic save): the new content is an
///     edit of the file it replaces, judged and locked like a rewrite of it.
/// A directory is not renamed.
fn renameApply(src: []const u8, dst: []const u8) u32 {
    if (ex.remote != null and (isGitMeta(src) or isGitMeta(dst))) return NFS3ERR_ROFS;
    var sb: [4096]u8 = undefined;
    var db: [4096]u8 = undefined;
    const spath = safePath(src, &sb, false) orelse return NFS3ERR_ACCES;
    const dpath = safePath(dst, &db, false) orelse return NFS3ERR_ACCES;
    var sst: c.struct_stat = undefined;
    if (c.lstat(spath.ptr, &sst) != 0) return errnoToNfs(rt.errnoVal());
    if (!isReg(&sst)) return NFS3ERR_ACCES;
    if (std.mem.eql(u8, src, dst)) return NFS3_OK;
    if (shadowFind(src)) |s| {
        const status = shadowPublish(s, true, true);
        if (status != NFS3_OK) return status;
    }
    if (shadowFind(dst)) |s| {
        const status = shadowPublish(s, true, true);
        if (status != NFS3_OK) return status;
    }
    const src_owned = ownsWhole(src);
    if (!src_owned and !claimWhole(src)) return NFS3ERR_ACCES;
    var release_src_on_fail = !src_owned;
    defer if (release_src_on_fail) releaseLocks(src);
    const src_ino: u64 = @intCast(sst.st_ino);

    var dst_st: c.struct_stat = undefined;
    if (c.lstat(dpath.ptr, &dst_st) != 0) {
        if (!claimWhole(dst)) return NFS3ERR_ACCES;
        if (c.rename(spath.ptr, dpath.ptr) != 0) {
            const err = rt.errnoVal();
            releaseLocks(dst);
            return errnoToNfs(err);
        }
        if (ex.remote) |rem| {
            const rfd = c.open(dpath.ptr, c.O_RDONLY | c.O_NOFOLLOW);
            if (rfd >= 0) {
                defer _ = c.close(rfd);
                var rst: c.struct_stat = undefined;
                if (readRegularFd(rfd, &rst)) |bytes| {
                    defer rt.allocator.free(bytes);
                    const pm: u32 = @intCast((rst.st_mode & 0o777) | 0o200);
                    _ = rem.pushFile(rem.ctx, dst, bytes, pm);
                }
            }
            _ = rem.deleteFile(rem.ctx, src);
        }
        refreshInode(dst);
        release_src_on_fail = false;
        releaseLocks(src);
        registerPath(src_ino, dst);
        return NFS3_OK;
    }
    if (isDir(&dst_st)) return NFS3ERR_ISDIR;
    if (!isReg(&dst_st)) return NFS3ERR_ACCES;

    const s = shadowOpen(dst) orelse return NFS3ERR_IO;
    const fd = c.open(spath.ptr, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) {
        shadowFree(s);
        return errnoToNfs(rt.errnoVal());
    }
    defer _ = c.close(fd);
    // Re-stat the opened fd AFTER shadowPublish(src), so size is never stale
    var src_fd_st: c.struct_stat = undefined;
    if (c.fstat(fd, &src_fd_st) != 0 or !isReg(&src_fd_st)) {
        shadowFree(s);
        return NFS3ERR_ACCES;
    }
    const size: usize = @intCast(src_fd_st.st_size);
    if (!shadowGrow(s, size) or !preadAll(fd, s.data[0..size])) {
        shadowFree(s);
        return NFS3ERR_IO;
    }
    s.len = size;
    s.agree = 0;
    shadowTouch(s);
    const status = shadowPublish(s, true, true);
    if (status != NFS3_OK) return status;
    _ = c.unlink(spath.ptr);
    if (ex.remote) |rem| _ = rem.deleteFile(rem.ctx, src);
    release_src_on_fail = false;
    releaseLocks(src);
    registerPath(src_ino, dst);
    return NFS3_OK;
}

fn childRel(rel: []const u8, name: []const u8, buf: *[4096]u8) ?[]const u8 {
    if (rel.len + 1 + name.len > buf.len) return null;
    var n: usize = 0;
    if (rel.len > 0) {
        @memcpy(buf[0..rel.len], rel);
        n = rel.len;
        buf[n] = '/';
        n += 1;
    }
    @memcpy(buf[n..][0..name.len], name);
    return buf[0 .. n + name.len];
}

fn parentRel(rel: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, rel, '/')) |i| return rel[0..i];
    return "";
}

fn lookup(r: *Reader, o: *Out) bool {
    const dir_rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
    const name = r.opaque_();
    if (r.bad) return false;
    var dst: c.struct_stat = undefined;
    if (!lstatRel(dir_rel, &dst) or !isDir(&dst)) return failAttr(o, NFS3ERR_NOTDIR);
    var cb: [4096]u8 = undefined;
    if (!validName(name, true)) return failPostOp(o, NFS3ERR_INVAL, dir_rel);
    const target: []const u8 = if (std.mem.eql(u8, name, "."))
        dir_rel
    else if (std.mem.eql(u8, name, ".."))
        parentRel(dir_rel)
    else
        childRel(dir_rel, name, &cb) orelse return failPostOp(o, NFS3ERR_NAMETOOLONG, dir_rel);
    var st: c.struct_stat = undefined;
    if (!lstatRel(target, &st)) return failPostOp(o, errnoToNfs(rt.errnoVal()), dir_rel);
    if (ex.remote) |rem| {
        if (isReg(&st) and shadowFind(target) == null and !isGitMeta(target)) {
            var spb: [4096]u8 = undefined;
            if (safePath(target, &spb, false)) |sp| {
                rem.syncFile(rem.ctx, target, sp);
                _ = lstatRel(target, &st);
            }
        }
    }
    registerPath(@as(u64, st.st_ino), target);
    o.u32_(NFS3_OK);
    o.opaque_(&fhBytes(@as(u64, st.st_ino)));
    o.boolean(true);
    putFattr(o, &st);
    putPostOp(o, dir_rel);
    return true;
}

fn read(r: *Reader, o: *Out) bool {
    const rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
    const offset = r.u64_();
    var count = r.u32_();
    if (r.bad) return false;
    if (count > 1024 * 1024) count = 1024 * 1024;
    touchLocks(rel, offset, count); // reading inside a lock keeps it alive
    var pb: [4096]u8 = undefined;
    const p = safePath(rel, &pb, false) orelse return failAttr(o, NFS3ERR_ACCES);
    if (ex.remote) |rem| {
        if (shadowFind(rel) == null and !isGitMeta(rel)) rem.syncFile(rem.ctx, rel, p);
    }
    const fd = c.open(p.ptr, c.O_RDONLY | c.O_NOFOLLOW);
    if (fd < 0) return failPostOp(o, errnoToNfs(rt.errnoVal()), rel);
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return failAttr(o, NFS3ERR_IO);
    if (isDir(&st)) {
        o.u32_(NFS3ERR_ISDIR);
        o.boolean(true);
        putFattr(o, &st);
        return true;
    }
    const hdr_len = 4 + 4 + 84 + 4 + 4 + 4;
    if (o.len + hdr_len + count + 4 > o.buf.len) count = @intCast(o.buf.len - o.len - hdr_len - 4);
    const data_at = o.len + hdr_len;
    var got: usize = 0;
    if (shadowFind(rel)) |s| { // pending writes are visible to their writer
        st.st_size = @intCast(s.len);
        if (offset < s.len) {
            const off: usize = @intCast(offset);
            got = @min(@as(usize, count), s.len - off);
            @memcpy(o.buf[data_at..][0..got], s.data[off..][0..got]);
        }
    } else {
        const n = c.pread(fd, o.buf[data_at..].ptr, count, @intCast(offset));
        if (n < 0) {
            o.u32_(errnoToNfs(rt.errnoVal()));
            o.boolean(true);
            putFattr(o, &st);
            return true;
        }
        got = @intCast(n);
    }
    o.u32_(NFS3_OK);
    o.boolean(true);
    putFattr(o, &st);
    o.u32_(@intCast(got));
    o.boolean(offset + got >= @as(u64, @intCast(st.st_size)));
    o.u32_(@intCast(got));
    std.debug.assert(o.len == data_at);
    o.len += got;
    const pad = (4 - got % 4) % 4;
    @memset(o.buf[o.len..][0..pad], 0);
    o.len += pad;
    return true;
}

fn readdir(r: *Reader, o: *Out, plus: bool) bool {
    const rel = readFh(r) orelse return failAttr(o, NFS3ERR_STALE);
    const cookie = r.u64_();
    _ = r.u64_(); // cookieverf
    if (plus) _ = r.u32_(); // dircount
    var maxcount = r.u32_();
    if (r.bad) return false;
    if (maxcount > 512 * 1024) maxcount = 512 * 1024;
    var pb: [4096]u8 = undefined;
    const p = safePath(rel, &pb, false) orelse return failAttr(o, NFS3ERR_ACCES);
    const dfd = c.open(p.ptr, c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW);
    if (dfd < 0) return failPostOp(o, errnoToNfs(rt.errnoVal()), rel);
    const dir = c.fdopendir(dfd);
    if (dir == null) {
        const err = rt.errnoVal();
        _ = c.close(dfd);
        return failPostOp(o, errnoToNfs(err), rel);
    }
    defer _ = c.closedir(dir);

    const start = o.len;
    o.u32_(NFS3_OK);
    putPostOp(o, rel);
    o.u64_(0); // cookieverf

    var index: u64 = 0;
    var eof = true;
    while (true) {
        const ent = c.readdir(dir);
        if (ent == null) break;
        index += 1;
        if (index <= cookie) continue;
        const name_ptr: [*:0]const u8 = @ptrCast(&ent.*.d_name);
        const name = std.mem.sliceTo(name_ptr, 0);
        // budget: the fixed part of an entry is under 220 bytes plus the name
        if (o.len - start + 220 + name.len > maxcount) {
            eof = false;
            break;
        }
        o.boolean(true); // value follows
        o.u64_(@as(u64, ent.*.d_ino));
        o.opaque_(name);
        o.u64_(index);
        if (plus) {
            var cb: [4096]u8 = undefined;
            const is_dot = std.mem.eql(u8, name, ".");
            const is_dotdot = std.mem.eql(u8, name, "..");
            const crel: []const u8 = if (is_dot) rel else if (is_dotdot) parentRel(rel) else (childRel(rel, name, &cb) orelse "");
            var st: c.struct_stat = undefined;
            if (lstatRel(crel, &st)) {
                o.boolean(true);
                putFattr(o, &st);
                if (is_dotdot) {
                    o.boolean(false);
                } else {
                    registerPath(@as(u64, st.st_ino), crel);
                    o.boolean(true);
                    o.opaque_(&fhBytes(@as(u64, st.st_ino)));
                }
            } else {
                o.boolean(false);
                o.boolean(false);
            }
        }
    }
    o.boolean(false); // no more entries
    o.boolean(eof);
    return true;
}

// ── RPC ──
fn process(msg: []const u8, o: *Out) bool {
    var r = Reader{ .buf = msg };
    const xid = r.u32_();
    const mtype = r.u32_();
    const rpcvers = r.u32_();
    const prog = r.u32_();
    const vers = r.u32_();
    const proc = r.u32_();
    _ = r.u32_(); // cred flavor
    _ = r.opaque_(); // cred body
    _ = r.u32_(); // verf flavor
    _ = r.opaque_(); // verf body
    if (r.bad or mtype != 0) return false;

    o.u32_(xid);
    o.u32_(1); // REPLY
    if (rpcvers != 2) {
        o.u32_(1); // MSG_DENIED
        o.u32_(0); // RPC_MISMATCH
        o.u32_(2);
        o.u32_(2);
        return true;
    }
    o.u32_(0); // MSG_ACCEPTED
    o.u32_(0); // verf AUTH_NONE
    o.u32_(0);

    if (prog != PROG_NFS and prog != PROG_MOUNT) {
        o.u32_(1); // PROG_UNAVAIL
        return true;
    }
    if (vers != 3) {
        o.u32_(2); // PROG_MISMATCH
        o.u32_(3);
        o.u32_(3);
        return true;
    }
    o.u32_(0); // SUCCESS
    const mark = o.len;
    const ok = if (prog == PROG_NFS) nfsProc(proc, &r, o) else mountProc(proc, &r, o);
    if (!ok) {
        o.len = mark - 4;
        o.u32_(3); // PROC_UNAVAIL
        return true;
    }
    if (r.bad) {
        o.len = mark - 4;
        o.u32_(4); // GARBAGE_ARGS
    }
    return true;
}

// ── connections ──

var out_store: [OUT_CAP]u8 = undefined;

fn sendAll(fd: c_int, data: []const u8) bool {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = c.send(fd, data[sent..].ptr, data.len - sent, 0);
        if (n <= 0) {
            if (n < 0 and rt.errnoVal() == c.EINTR) continue;
            return false;
        }
        sent += @intCast(n);
    }
    return true;
}

fn closeConn(cn: *Conn) void {
    if (cn.fd >= 0) _ = c.close(cn.fd);
    if (cn.rx.len > 0) rt.allocator.free(cn.rx);
    if (cn.msg.len > 0) rt.allocator.free(cn.msg);
    cn.* = .{};
}

/// Handle whole records already in cn.rx; false means close the connection.
fn drain(cn: *Conn) bool {
    while (true) {
        if (cn.rx_len < 4) return true;
        const hdr = std.mem.readInt(u32, cn.rx[0..4], .big);
        const last = (hdr & 0x80000000) != 0;
        const flen: usize = hdr & 0x7fffffff;
        if (flen > MAX_MSG) return false;
        if (cn.rx_len < 4 + flen) return true;
        if (cn.msg_len + flen > MAX_MSG) return false;
        @memcpy(cn.msg[cn.msg_len..][0..flen], cn.rx[4..][0..flen]);
        cn.msg_len += flen;
        std.mem.copyForwards(u8, cn.rx[0 .. cn.rx_len - 4 - flen], cn.rx[4 + flen .. cn.rx_len]);
        cn.rx_len -= 4 + flen;
        if (!last) continue;
        var o = Out{ .buf = &out_store, .len = 4 };
        const reply = process(cn.msg[0..cn.msg_len], &o);
        cn.msg_len = 0;
        if (o.overflow) return false;
        if (reply) {
            std.mem.writeInt(u32, out_store[0..4], 0x80000000 | @as(u32, @intCast(o.len - 4)), .big);
            if (!sendAll(cn.fd, out_store[0..o.len])) return false;
        }
    }
}

// ── embedding API (the daemon's side) ──

/// The lock table the write gate reads. Call once when the daemon starts.
pub fn init(lt: *c.LockTable) void {
    lock_table = lt;
    var ts: c.struct_timespec = undefined;
    _ = c.clock_gettime(c.CLOCK_REALTIME, &ts);
    std.mem.writeInt(u64, &write_verf, (@as(u64, @intCast(ts.tv_sec)) << 24) ^ @as(u64, @intCast(ts.tv_nsec)), .big);
}

pub const OpenError = error{ BadRoot, TooMany, Socket, OutOfMemory };

/// Open (or find) the export of an agent session over `root`. Returns the
/// loopback port its MOUNT and NFS server listen on. The session is the lock
/// owner: it is the bridge session the agent's `alock lock` calls arrive on.
pub fn open(root: []const u8, session: []const u8) OpenError!u16 {
    return openWithHooks(root, session, null);
}

/// Open a remote-backed NFSv3 export whose locking and overlay persistence
/// run through `hooks` (used by `coact -p` inside a linked sesh directory).
pub fn openRemote(root: []const u8, session: []const u8, hooks: RemoteHooks) OpenError!u16 {
    var ts: c.struct_timespec = undefined;
    _ = c.clock_gettime(c.CLOCK_REALTIME, &ts);
    std.mem.writeInt(u64, &write_verf, (@as(u64, @intCast(ts.tv_sec)) << 24) ^ @as(u64, @intCast(ts.tv_nsec)), .big);
    return openWithHooks(root, session, hooks);
}

fn openWithHooks(root: []const u8, session: []const u8, hooks: ?RemoteHooks) OpenError!u16 {
    if (session.len == 0 or session.len > 128) return error.BadRoot;
    for (&exports) |*e| {
        if (e.in_use and std.mem.eql(u8, e.session[0..e.session_len], session)) return e.port;
    }
    var root_z: [4096]u8 = undefined;
    if (root.len == 0 or root.len >= root_z.len) return error.BadRoot;
    @memcpy(root_z[0..root.len], root);
    root_z[root.len] = 0;
    var real: [4096]u8 = undefined;
    if (c.realpath(&root_z, &real) == null) return error.BadRoot;
    var rl = std.mem.sliceTo(@as([*:0]u8, @ptrCast(&real)), 0).len;
    if (rl >= 1024) return error.BadRoot;
    if (rl > 1 and real[rl - 1] == '/') rl -= 1;

    const slot: *Export = for (&exports) |*e| {
        if (!e.in_use) break e;
    } else return error.TooMany;

    const fd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (fd < 0) return error.Socket;
    var one: c_int = 1;
    _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_REUSEADDR, &one, @sizeOf(c_int));
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    if (@hasField(c.struct_sockaddr_in, "sin_len")) addr.sin_len = @sizeOf(c.struct_sockaddr_in);
    addr.sin_family = c.AF_INET;
    addr.sin_port = 0; // any free port
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x7f000001);
    var alen: c.socklen_t = @sizeOf(c.struct_sockaddr_in);
    if (c.bind(fd, @ptrCast(&addr), alen) != 0 or c.listen(fd, 16) != 0 or
        c.getsockname(fd, @ptrCast(&addr), &alen) != 0)
    {
        _ = c.close(fd);
        return error.Socket;
    }

    slot.* = .{
        .in_use = true,
        .session_len = session.len,
        .root_len = rl,
        .listen_fd = fd,
        .port = std.mem.bigToNative(u16, addr.sin_port),
        .remote = hooks,
    };
    @memcpy(slot.session[0..session.len], session);
    @memcpy(slot.root[0..rl], real[0..rl]);
    return slot.port;
}

fn closeExport(e: *Export) void {
    for (&e.conns) |*cn| closeConn(cn);
    // the writer is gone: whatever it finished (a complete valid edit still
    // waiting for its quiet period) lands, the rest is dropped
    ex = e;
    for (&e.shadows) |*s| {
        if (s.used) _ = shadowPublish(s, true, true);
    }
    if (e.listen_fd >= 0) _ = c.close(e.listen_fd);
    var it = e.ino_map.valueIterator();
    while (it.next()) |p| rt.allocator.free(p.*);
    e.ino_map.deinit(rt.allocator);
    e.* = .{};
}

/// Close the export of a session (its agent is gone). Any complete, valid
/// pending shadow still waiting for its quiet period is flushed; conflicting
/// or invalid shadows are dropped.
pub fn closeSession(session: []const u8) bool {
    for (&exports) |*e| {
        if (e.in_use and std.mem.eql(u8, e.session[0..e.session_len], session)) {
            closeExport(e);
            return true;
        }
    }
    return false;
}

/// Is any export open? The daemon stays up while one is.
pub fn active() bool {
    for (&exports) |*e| {
        if (e.in_use) return true;
    }
    return false;
}

/// How long the daemon's poll may sleep: shadows waiting for their quiet
/// period need a timer, otherwise nothing does.
pub fn pollTimeoutMs() c_int {
    return if (anyShadow()) 100 else -1;
}

/// Publish shadows whose writer has gone quiet. Call every loop pass.
pub fn tick() void {
    flushQuietShadows();
}

const PollSlot = struct { exp: u8, kind: u8, conn: u8 };
pub const MAX_POLL = MAX_EXPORTS * (MAX_CONNS + 1);
var poll_map: [MAX_POLL]PollSlot = undefined;

/// Fill `fds` with every listener and connection to watch; returns the count.
pub fn collect(fds: []c.struct_pollfd) usize {
    var n: usize = 0;
    for (&exports, 0..) |*e, ei| {
        if (!e.in_use or n >= fds.len) continue;
        fds[n] = .{ .fd = e.listen_fd, .events = c.POLLIN, .revents = 0 };
        poll_map[n] = .{ .exp = @intCast(ei), .kind = 0, .conn = 0 };
        n += 1;
        for (&e.conns, 0..) |*cn, ci| {
            if (cn.fd < 0 or n >= fds.len) continue;
            fds[n] = .{ .fd = cn.fd, .events = c.POLLIN, .revents = 0 };
            poll_map[n] = .{ .exp = @intCast(ei), .kind = 1, .conn = @intCast(ci) };
            n += 1;
        }
    }
    return n;
}

fn acceptConn(e: *Export) void {
    const nfd = c.accept(e.listen_fd, null, null);
    if (nfd < 0) return;
    for (&e.conns) |*cn| {
        if (cn.fd >= 0) continue;
        var on: c_int = 1;
        _ = c.setsockopt(nfd, c.IPPROTO_TCP, c.TCP_NODELAY, &on, @sizeOf(c_int));
        if (@hasDecl(c, "SO_NOSIGPIPE")) _ = c.setsockopt(nfd, c.SOL_SOCKET, c.SO_NOSIGPIPE, &on, @sizeOf(c_int));
        const rx = rt.allocator.alloc(u8, MAX_MSG + 8) catch break;
        const msg = rt.allocator.alloc(u8, MAX_MSG) catch {
            rt.allocator.free(rx);
            break;
        };
        cn.* = .{ .fd = nfd, .rx = rx, .msg = msg };
        return;
    }
    _ = c.close(nfd);
}

fn serveConn(cn: *Conn) void {
    if (cn.rx_len >= cn.rx.len) {
        closeConn(cn);
        return;
    }
    const got = c.recv(cn.fd, cn.rx[cn.rx_len..].ptr, cn.rx.len - cn.rx_len, 0);
    if (got <= 0) {
        closeConn(cn);
        return;
    }
    cn.rx_len += @intCast(got);
    if (!drain(cn)) closeConn(cn);
}

/// Handle whatever `poll` reported on the descriptors `collect` returned.
pub fn service(fds: []c.struct_pollfd, n: usize) void {
    for (0..n) |i| {
        if (fds[i].revents == 0) continue;
        const m = poll_map[i];
        const e = &exports[m.exp];
        if (!e.in_use) continue; // closed since collect
        ex = e;
        if (m.kind == 0) {
            if (e.listen_fd == fds[i].fd) acceptConn(e);
            continue;
        }
        const cn = &e.conns[m.conn];
        if (cn.fd == fds[i].fd) serveConn(cn);
    }
}

