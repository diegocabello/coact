//! Framed Unix domain socket IPC and deadline-bounded transfer primitives.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;
const config = @import("config.zig");

const sock_path: [:0]const u8 = config.alock_sock_dir ++ "/daemon.sock";

pub export fn ipc_now_ms() c_longlong {
    return rt.nowMs();
}

fn deadline(fd: c_int, writing: c_int) c_longlong {
    var tv: c.struct_timeval = std.mem.zeroes(c.struct_timeval);
    var size: c.socklen_t = @sizeOf(c.struct_timeval);
    _ = c.getsockopt(
        fd,
        c.SOL_SOCKET,
        if (writing != 0) c.SO_SNDTIMEO else c.SO_RCVTIMEO,
        &tv,
        &size,
    );
    const timeout: c_longlong = @as(c_longlong, @intCast(tv.tv_sec)) * 1000 +
        @divTrunc(@as(c_longlong, @intCast(tv.tv_usec)), 1000);
    return ipc_now_ms() + (if (timeout != 0) timeout else 10000);
}

pub export fn ipc_transfer(
    fd: c_int,
    data: ?*anyopaque,
    size_in: usize,
    writing: c_int,
    until: c_longlong,
    abort_flag: ?*volatile c.sig_atomic_t,
) c_int {
    if (size_in == 0) return 0;
    const base = data orelse return -1;
    var p: [*]u8 = @ptrCast(base);
    var size: usize = size_in;

    var sock_type: c_int = 0;
    var type_size: c.socklen_t = @sizeOf(c_int);
    const is_socket = c.getsockopt(fd, c.SOL_SOCKET, c.SO_TYPE, &sock_type, &type_size) == 0;

    const send_flags: c_int = if (@hasDecl(c, "MSG_NOSIGNAL"))
        c.MSG_DONTWAIT | c.MSG_NOSIGNAL
    else
        c.MSG_DONTWAIT;

    while (size > 0) {
        if (abort_flag) |flag| {
            if (flag.* != 0) return -1;
        }
        const left = until - ipc_now_ms();
        if (left <= 0) return -1;
        const poll_timeout: c_int = if (left > std.math.maxInt(c_int))
            std.math.maxInt(c_int)
        else
            @intCast(left);
        var wait = c.struct_pollfd{
            .fd = fd,
            .events = if (writing != 0) c.POLLOUT else c.POLLIN,
            .revents = 0,
        };
        const ready = c.poll(&wait, 1, poll_timeout);
        if (ready < 0 and rt.errnoVal() == c.EINTR) continue;
        if (ready <= 0) return -1;

        const n: isize = if (is_socket)
            (if (writing != 0) c.send(fd, p, size, send_flags) else c.recv(fd, p, size, c.MSG_DONTWAIT))
        else
            (if (writing != 0) c.write(fd, p, size) else c.read(fd, p, size));

        if (n < 0) {
            const err = rt.errnoVal();
            if (err == c.EINTR or err == c.EAGAIN or err == c.EWOULDBLOCK) continue;
            return -1;
        }
        if (n <= 0) return -1;
        const step: usize = @intCast(n);
        p += step;
        size -= step;
    }
    return 0;
}

pub export fn ipc_socket_path(file: [*c]const u8, out: [*c]u8, outsz: usize) void {
    _ = file;
    if (out == null or outsz == 0) return;
    rt.copyStrZ(out[0..outsz], sock_path);
}

pub export fn ipc_listen(path: [*c]const u8) c_int {
    if (path == null) return -1;
    const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM, 0);
    if (fd < 0) return -1;

    var addr: c.struct_sockaddr_un = std.mem.zeroes(c.struct_sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    _ = c.strncpy(@ptrCast(&addr.sun_path), path, @sizeOf(@TypeOf(addr.sun_path)) - 1);

    _ = c.unlink(path);
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(c.struct_sockaddr_un)) < 0) {
        _ = c.close(fd);
        return -1;
    }
    if (c.listen(fd, 8) < 0) {
        _ = c.close(fd);
        _ = c.unlink(path);
        return -1;
    }
    return fd;
}

pub export fn ipc_connect(path: [*c]const u8) c_int {
    if (path == null) return -1;
    const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM, 0);
    if (fd < 0) return -1;

    if (@hasDecl(c, "SO_NOSIGPIPE")) {
        var one: c_int = 1;
        _ = c.setsockopt(fd, c.SOL_SOCKET, c.SO_NOSIGPIPE, &one, @sizeOf(c_int));
    }

    var addr: c.struct_sockaddr_un = std.mem.zeroes(c.struct_sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    _ = c.strncpy(@ptrCast(&addr.sun_path), path, @sizeOf(@TypeOf(addr.sun_path)) - 1);

    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.struct_sockaddr_un)) < 0) {
        _ = c.close(fd);
        return -1;
    }
    return fd;
}

pub export fn ipc_send(fd: c_int, data: [*c]const u8, len: usize) c_int {
    if (len > config.frame_limit) return -1;
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, @intCast(len), .little);
    const until = deadline(fd, 1);
    if (ipc_transfer(fd, &buf, 4, 1, until, null) != 0) return -1;
    if (ipc_transfer(fd, @constCast(@ptrCast(data)), len, 1, until, null) != 0) return -1;
    return 0;
}

pub export fn ipc_recv(fd: c_int, out_len: [*c]usize) [*c]u8 {
    var hdr: [4]u8 = undefined;
    const until = deadline(fd, 0);
    if (ipc_transfer(fd, &hdr, 4, 0, until, null) != 0) return null;

    const len: usize = std.mem.readInt(u32, &hdr, .little);
    if (len == 0 or len > config.frame_limit) return null;

    const raw = c.malloc(len) orelse return null;
    const buf: [*c]u8 = @ptrCast(raw);
    if (ipc_transfer(fd, raw, len, 0, until, null) != 0) {
        c.free(raw);
        return null;
    }
    if (out_len != null) out_len.* = len;
    return buf;
}

pub export fn ipc_cleanup(path: [*c]const u8) void {
    if (path != null) _ = c.unlink(path);
}
