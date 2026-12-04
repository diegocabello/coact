//! Root library module for alock (all C-ABI exports except `main`).
pub const c = @import("c.zig");
pub const config = @import("config.zig");
pub const lock = @import("lock.zig");
pub const turns = @import("turns.zig");
pub const events = @import("events.zig");
pub const syntax = @import("syntax.zig");
pub const ipc = @import("ipc.zig");
pub const account_io = @import("account_io.zig");
pub const history = @import("history.zig");
pub const nab_embed = @import("nab_embed.zig");
pub const daemon = @import("daemon.zig");
pub const main_mod = @import("main.zig");
pub const merge = @import("merge.zig");
pub const activity = @import("activity.zig");
pub const account = @import("account.zig");
pub const transport = @import("transport.zig");
pub const nfs = @import("nfs.zig");
pub const run = @import("run.zig");

comptime {
    _ = c;
    _ = config;
    _ = lock;
    _ = turns;
    _ = events;
    _ = syntax;
    _ = ipc;
    _ = account_io;
    _ = history;
    _ = nab_embed;
    _ = daemon;
    _ = main_mod;
    _ = merge;
    _ = activity;
    _ = account;
    _ = transport;
    _ = nfs;
    _ = run;
}
