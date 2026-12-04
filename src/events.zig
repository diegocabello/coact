//! Best-effort, editor-neutral notifications of accepted file changes.
const std = @import("std");
const rt = @import("c.zig");
const c = rt.c;

pub export fn events_change(
    file: ?[*:0]const u8,
    start: u32,
    end: u32,
    agent: ?[*:0]const u8,
    author: ?[*:0]const u8,
) void {
    const uid = c.getuid();
    var default_dir_buf: [128]u8 = undefined;
    const default_dir = rt.bufPrintZ(&default_dir_buf, "/tmp/alock-events-{d}", .{uid}) catch return;

    const env_dir: ?[*:0]const u8 = c.getenv("ALOCK_EVENT_DIR");
    const directory: [*:0]const u8 = if (env_dir != null and env_dir.?[0] != 0)
        env_dir.?
    else
        default_dir.ptr;
    const dir_slice = std.mem.span(directory);

    var info: c.struct_stat = undefined;
    if (c.lstat(directory, &info) != 0 or
        (info.st_mode & c.S_IFMT) != c.S_IFDIR or
        info.st_uid != uid or
        (info.st_mode & 0o077) != 0)
    {
        return;
    }

    const entries = @as(?*c.DIR, c.opendir(directory)) orelse return;
    defer _ = c.closedir(entries);

    var out: std.Io.Writer.Allocating = .init(rt.allocator);
    defer out.deinit();
    std.json.Stringify.value(.{
        .kind = "change",
        .file = rt.cstrSlice(file),
        .line_start = start,
        .line_end = end,
        .agent = rt.cstrSlice(agent),
        .author = rt.cstrSlice(author),
    }, .{}, &out.writer) catch return;
    out.writer.writeByte('\n') catch return;
    const payload = out.written();

    const fd = c.socket(c.AF_UNIX, c.SOCK_DGRAM, 0);
    if (fd < 0) return;
    defer _ = c.close(fd);

    while (@as(?*c.struct_dirent, c.readdir(entries))) |entry| {
        const name_ptr: [*:0]const u8 = @ptrCast(&entry.d_name);
        const name = std.mem.span(name_ptr);
        const is_stream = name.len > 7 and std.mem.endsWith(u8, name, ".stream");
        const is_datagram = name.len > 5 and std.mem.endsWith(u8, name, ".sock");
        if (!is_stream and !is_datagram) continue;

        var address = std.mem.zeroes(c.struct_sockaddr_un);
        address.sun_family = c.AF_UNIX;
        const path = rt.bufPrintZ(&address.sun_path, "{s}/{s}", .{ dir_slice, name }) catch continue;

        if (c.lstat(path.ptr, &info) != 0 or
            (info.st_mode & c.S_IFMT) != c.S_IFSOCK or
            info.st_uid != uid)
        {
            continue;
        }

        const addr_ptr: *const c.struct_sockaddr = @ptrCast(&address);
        const addr_len: c.socklen_t = @sizeOf(c.struct_sockaddr_un);

        if (is_stream) {
            const client = c.socket(c.AF_UNIX, c.SOCK_STREAM, 0);
            if (client < 0) continue;
            defer _ = c.close(client);

            const flags = c.fcntl(client, c.F_GETFL);
            if (flags < 0 or c.fcntl(client, c.F_SETFL, flags | c.O_NONBLOCK) < 0) {
                continue;
            }
            if (@hasDecl(c, "SO_NOSIGPIPE")) {
                var one: c_int = 1;
                _ = c.setsockopt(client, c.SOL_SOCKET, c.SO_NOSIGPIPE, &one, @sizeOf(c_int));
            }
            if (c.connect(client, addr_ptr, addr_len) == 0) {
                var sent: usize = 0;
                while (sent < payload.len) {
                    var send_flags: c_int = c.MSG_DONTWAIT;
                    if (@hasDecl(c, "MSG_NOSIGNAL")) {
                        send_flags |= c.MSG_NOSIGNAL;
                    }
                    const n = c.send(client, payload.ptr + sent, payload.len - sent, send_flags);
                    if (n <= 0) break;
                    sent += @intCast(n);
                }
            }
        } else {
            _ = c.sendto(fd, payload.ptr, payload.len, c.MSG_DONTWAIT, addr_ptr, addr_len);
        }
    }
}
