const std = @import("std");

fn pathExists(b: *std.Build, path: []const u8) bool {
    const io = b.graph.io;
    if (std.fs.path.isAbsolute(path)) {
        std.Io.Dir.accessAbsolute(io, path, .{}) catch return false;
        return true;
    }
    b.root.root_dir.handle.access(io, path, .{}) catch return false;
    return true;
}

fn lazyPath(b: *std.Build, path: []const u8) std.Build.LazyPath {
    if (std.fs.path.isAbsolute(path) or std.mem.startsWith(u8, path, ".."))
        return .{ .cwd_relative = path };
    return b.path(path);
}

fn resolveAbsolute(b: *std.Build, path: []const u8) []const u8 {
    if (std.fs.path.isAbsolute(path)) return path;
    return b.root.joinString(b.allocator, path) catch @panic("OOM");
}

const zstd_files = [_][]const u8{
    "common/debug.c",
    "common/entropy_common.c",
    "common/error_private.c",
    "common/fse_decompress.c",
    "common/pool.c",
    "common/threading.c",
    "common/xxhash.c",
    "common/zstd_common.c",
    "compress/fse_compress.c",
    "compress/hist.c",
    "compress/huf_compress.c",
    "compress/zstd_compress.c",
    "compress/zstd_compress_literals.c",
    "compress/zstd_compress_sequences.c",
    "compress/zstd_compress_superblock.c",
    "compress/zstd_double_fast.c",
    "compress/zstd_fast.c",
    "compress/zstd_lazy.c",
    "compress/zstd_ldm.c",
    "compress/zstd_opt.c",
    "compress/zstd_preSplit.c",
    "compress/zstdmt_compress.c",
    "decompress/huf_decompress.c",
    "decompress/zstd_ddict.c",
    "decompress/zstd_decompress.c",
    "decompress/zstd_decompress_block.c",
};

const dtob_files = [_][]const u8{
    "src/trit.c",
    "src/lexer.c",
    "src/ast.c",
    "src/parser.c",
    "src/serialize.c",
    "src/extra.c",
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.option(
        std.builtin.OptimizeMode,
        "optimize",
        "Prioritize performance, safety, or binary size (default: safe)",
    ) orelse .safe;
    const os_tag = target.result.os.tag;
    const arch = target.result.cpu.arch;

    const turn_lease_seconds = b.option(i64, "turn-lease-seconds", "Turn lease TTL in seconds") orelse 30;
    const bridge_heartbeat_seconds = b.option(i64, "bridge-heartbeat-seconds", "Bridge heartbeat interval in seconds") orelse 5;
    const bridge_lease_seconds = b.option(i64, "bridge-lease-seconds", "Bridge lease timeout in seconds") orelse 30;
    const awatch_sock = b.option([]const u8, "awatch-sock", "awatch datagram socket path") orelse "/tmp/awatch.sock";
    const alock_sock_dir = b.option([]const u8, "alock-sock-dir", "alock daemon socket directory") orelse "/tmp/alock";
    const nab_dir = b.option([]const u8, "nab-dir", "Path to BLAKE3-256 nab source checkout") orelse
        if (pathExists(b, ".nab-src/src/nab.cc")) ".nab-src" else "../nab";
    const test_tools = b.option(bool, "test-tools", "Build integration test harnesses into bin/") orelse false;

    const options = b.addOptions();
    options.addOption(i64, "turn_lease_seconds", turn_lease_seconds);
    options.addOption(i64, "bridge_heartbeat_seconds", bridge_heartbeat_seconds);
    options.addOption(i64, "bridge_lease_seconds", bridge_lease_seconds);
    options.addOption([:0]const u8, "awatch_sock", b.allocator.dupeSentinel(u8, awatch_sock, 0) catch @panic("OOM"));
    options.addOption([:0]const u8, "alock_sock_dir", b.allocator.dupeSentinel(u8, alock_sock_dir, 0) catch @panic("OOM"));

    // ── vendored C/C++ dependencies (compiled directly by zig, no Makefile) ──
    const dtob_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    dtob_mod.addIncludePath(b.path("libdtob/lib"));
    dtob_mod.addIncludePath(b.path("libdtob/src"));
    dtob_mod.addCSourceFiles(.{
        .root = b.path("libdtob"),
        .files = &dtob_files,
        .flags = &.{ "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-DNDEBUG" },
    });
    const dtob_lib = b.addLibrary(.{ .name = "dtob", .linkage = .static, .root_module = dtob_mod });

    const nab_abs = resolveAbsolute(b, nab_dir);
    const zstd_root = lazyPath(b, b.pathJoin(&.{ nab_dir, "vendor/zstd" }));
    const blake3_root = lazyPath(b, b.pathJoin(&.{ nab_dir, "vendor/blake3" }));

    const zstd_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    zstd_mod.addIncludePath(zstd_root);
    zstd_mod.addCSourceFiles(.{
        .root = zstd_root,
        .files = &zstd_files,
        .flags = &.{ "-DZSTD_DISABLE_ASM", "-DZSTD_LEGACY_SUPPORT=0", "-DXXH_NAMESPACE=ZSTD_" },
    });
    const zstd_lib = b.addLibrary(.{ .name = "zstd", .linkage = .static, .root_module = zstd_mod });

    const blake3_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    blake3_mod.addIncludePath(blake3_root);
    if (arch == .aarch64) {
        blake3_mod.addCSourceFiles(.{
            .root = blake3_root,
            .files = &.{ "blake3.c", "blake3_dispatch.c", "blake3_portable.c", "blake3_neon.c" },
            .flags = &.{ "-std=c11", "-DBLAKE3_USE_NEON=1" },
        });
    } else if (arch == .x86_64 and os_tag != .windows) {
        blake3_mod.addCSourceFiles(.{
            .root = blake3_root,
            .files = &.{ "blake3.c", "blake3_dispatch.c", "blake3_portable.c" },
            .flags = &.{"-std=c11"},
        });
        for ([_][]const u8{
            "blake3_sse2_x86-64_unix.S",
            "blake3_sse41_x86-64_unix.S",
            "blake3_avx2_x86-64_unix.S",
            "blake3_avx512_x86-64_unix.S",
        }) |asm_file| {
            blake3_mod.addAssemblyFile(lazyPath(b, b.pathJoin(&.{ nab_dir, "vendor/blake3", asm_file })));
        }
    } else {
        blake3_mod.addCSourceFiles(.{
            .root = blake3_root,
            .files = &.{ "blake3.c", "blake3_dispatch.c", "blake3_portable.c" },
            .flags = &.{ "-std=c11", "-DBLAKE3_USE_NEON=0", "-DBLAKE3_NO_SSE2", "-DBLAKE3_NO_SSE41", "-DBLAKE3_NO_AVX2", "-DBLAKE3_NO_AVX512" },
        });
    }
    const blake3_lib = b.addLibrary(.{ .name = "blake3", .linkage = .static, .root_module = blake3_mod });

    const nab_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true, .link_libcpp = true });
    nab_mod.addIncludePath(zstd_root);
    nab_mod.addIncludePath(blake3_root);
    const nab_source_define = b.fmt("-DALOCK_NAB_SOURCE=\"{s}/src/nab.cc\"", .{nab_abs});
    const nab_flags: []const []const u8 = if (os_tag == .macos)
        &.{ "-std=c++17", "-Wno-deprecated-declarations", "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE", nab_source_define }
    else
        &.{ "-std=c++17", "-Wno-deprecated-declarations", nab_source_define };
    nab_mod.addCSourceFile(.{ .file = b.path("src/nab_backend.cc"), .flags = nab_flags });
    const nab_lib = b.addLibrary(.{ .name = "nab_backend", .linkage = .static, .root_module = nab_mod });

    // ── translated C/POSIX + alock headers (Zig 0.17+ addTranslateC) ──
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("src/c_headers.h"),
        .target = target,
        .optimize = optimize,
    });
    translate_c.addIncludePath(b.path("src"));
    translate_c.addIncludePath(b.path("libdtob/lib"));
    const c_headers_mod = translate_c.createModule();

    // ── alock library + standalone executable ──
    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    lib_mod.addOptions("build_options", options);
    lib_mod.addImport("c_headers", c_headers_mod);
    lib_mod.addIncludePath(b.path("src"));
    lib_mod.addIncludePath(b.path("libdtob/lib"));
    const lib = b.addLibrary(.{ .name = "alock", .linkage = .static, .root_module = lib_mod });
    b.installArtifact(lib);

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/alock.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .link_libcpp = true,
    });
    exe_mod.addOptions("build_options", options);
    exe_mod.addImport("c_headers", c_headers_mod);
    exe_mod.addIncludePath(b.path("src"));
    exe_mod.addIncludePath(b.path("libdtob/lib"));
    exe_mod.linkLibrary(dtob_lib);
    exe_mod.linkLibrary(nab_lib);
    exe_mod.linkLibrary(blake3_lib);
    exe_mod.linkLibrary(zstd_lib);
    if (os_tag != .macos) {
        exe_mod.linkSystemLibrary("pthread", .{});
        exe_mod.linkSystemLibrary("dl", .{});
        exe_mod.linkSystemLibrary("m", .{});
    }
    const exe = b.addExecutable(.{ .name = "coact", .root_module = exe_mod });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run coact").dependOn(&run_cmd.step);

    // ── optional integration test binaries (`-Dtest-tools=true`) ──
    if (test_tools) {
        const c_flags: []const []const u8 = &.{ "-std=c11", "-Wall", "-Wextra", "-Wno-deprecated-declarations" };
        const harness_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true, .link_libcpp = true });
        harness_mod.addIncludePath(b.path("src"));
        harness_mod.addIncludePath(b.path("libdtob/lib"));
        harness_mod.addCSourceFile(.{ .file = b.path("tests/bridge_harness.c"), .flags = c_flags });
        harness_mod.linkLibrary(lib);
        harness_mod.linkLibrary(dtob_lib);
        harness_mod.linkLibrary(nab_lib);
        harness_mod.linkLibrary(blake3_lib);
        harness_mod.linkLibrary(zstd_lib);
        b.installArtifact(b.addExecutable(.{ .name = "bridge-test", .root_module = harness_mod }));

        const nab_fix_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true, .link_libcpp = true });
        nab_fix_mod.addIncludePath(b.path("src"));
        nab_fix_mod.addCSourceFile(.{ .file = b.path("tests/nab_driver.c"), .flags = c_flags });
        nab_fix_mod.linkLibrary(nab_lib);
        nab_fix_mod.linkLibrary(blake3_lib);
        nab_fix_mod.linkLibrary(zstd_lib);
        b.installArtifact(b.addExecutable(.{ .name = "nab-fixture", .root_module = nab_fix_mod }));

        const leg_fix_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
        leg_fix_mod.addIncludePath(b.path("src"));
        leg_fix_mod.addIncludePath(b.path("libdtob/lib"));
        leg_fix_mod.addCSourceFile(.{ .file = b.path("tests/nab_history_fixture.c"), .flags = c_flags });
        leg_fix_mod.linkLibrary(dtob_lib);
        b.installArtifact(b.addExecutable(.{ .name = "legacy-nab-fixture", .root_module = leg_fix_mod }));
    }

    // `zig build test`: unit tests for the pieces that need no daemon
    const test_step = b.step("test", "Run unit tests (lock table, merge)");
    for ([_][]const u8{ "src/lock.zig", "src/merge.zig" }) |src| {
        const mod = b.createModule(.{
            .root_source_file = b.path(src),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        mod.addOptions("build_options", options);
        mod.addImport("c_headers", c_headers_mod);
        mod.addIncludePath(b.path("src"));
        mod.addIncludePath(b.path("libdtob/lib"));
        const t = b.addTest(.{ .root_module = mod });
        test_step.dependOn(&b.addRunArtifact(t).step);
    }
}
