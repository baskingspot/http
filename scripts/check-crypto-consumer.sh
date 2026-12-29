#!/usr/bin/env bash
# Assert http and its quic dependency resolve one tls package for a consumer (#83).
#
# `http` forwards -Dcrypto to both the tls and quic dependencies, and quic
# forwards it to its own tls dependency. Package identity in Zig includes the
# dependency arguments and the dependency's manifest hash, so a pin mismatch or
# a different backend argument gives the module graph two tls packages (or two
# copies of the same package). This gate builds a scratch consumer that depends
# on this repo by path, passes -Dcrypto=native to http, asserts at configure
# time that the module graph reached from its executable holds exactly one tls
# package and that http and quic resolve the same tls module, then builds and
# runs the artifact that imports `http`, `http.tls`, and `http.h3.engine.quic`.
#
# The graph walk uses std.Build.Module.getGraph (Zig 0.17) and the owning
# *.std.Build package of each exported `tls` module. An empty graph, a missing
# import, or a wrong crypto option fails rather than passing vacuously.
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(git -C "$script_dir" rev-parse --show-toplevel)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
consumer="$tmp/consumer"
mkdir -p "$consumer"

relative_repo=$(realpath --relative-to="$consumer" "$repo_root")

cat >"$consumer/build.zig" <<'EOF'
const std = @import("std");

const Build = std.Build;
const Module = std.Build.Module;
const mem = std.mem;
const print = std.debug.print;

const CryptoBackend = enum { auto, native, openssl, @"aws-lc", boringssl };

const TlsPackages = struct {
    owners: [16]*Build = undefined,
    count: usize = 0,

    fn add(self: *TlsPackages, graph: Module.Graph) void {
        for (graph.modules) |mod| {
            const exported_tls = mod.owner.modules.get("tls") orelse continue;
            if (exported_tls != mod) continue;
            var seen = false;
            for (self.owners[0..self.count]) |owner| {
                if (owner == mod.owner) {
                    seen = true;
                    break;
                }
            }
            if (seen) continue;
            if (self.count == self.owners.len) @panic("too many tls packages in the module graph");
            self.owners[self.count] = mod.owner;
            self.count += 1;
        }
    }

    fn describe(self: *const TlsPackages, b: *Build) void {
        for (self.owners[0..self.count]) |owner| {
            describePackage(owner, "tls", b);
        }
    }
};

fn cryptoOption(owner: *Build) []const u8 {
    const option = owner.user_input_options.get("crypto") orelse return "<unset>";
    return switch (option) {
        .scalar => |value| value,
        else => "<non-scalar>",
    };
}

fn describePackage(owner: *Build, label: []const u8, b: *Build) void {
    const root_path = owner.root.toString(b.allocator) catch "<unknown>";
    print(
        "consumer: {s} package dep_prefix={s} pkg_hash={s} crypto={s} root={s}\n",
        .{ label, owner.dep_prefix, owner.pkg_hash, cryptoOption(owner), root_path },
    );
}

fn findExportedTls(root: *Module) ?*Module {
    var found: ?*Module = null;
    for (root.getGraph().modules) |mod| {
        const exported_tls = mod.owner.modules.get("tls") orelse continue;
        if (exported_tls != mod) continue;
        if (found) |existing| {
            if (existing != mod) @panic("consumer: quic module graph reaches more than one tls package");
        } else {
            found = mod;
        }
    }
    return found;
}

fn assertCryptoNative(owner: *Build, label: []const u8) void {
    const crypto = cryptoOption(owner);
    if (!mem.eql(u8, crypto, "native")) {
        print("consumer: {s} resolved with crypto={s}, want native\n", .{ label, crypto });
        @panic("consumer did not forward -Dcrypto=native");
    }
}

pub fn build(b: *Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const crypto_backend = b.option(
        CryptoBackend,
        "crypto",
        "TLS crypto backend forwarded to http: auto, native, openssl, aws-lc, or boringssl",
    ) orelse @panic("consumer: pass -Dcrypto=<backend>");
    const http_dep = b.dependency("http", .{
        .target = target,
        .optimize = optimize,
        .crypto = crypto_backend,
    });
    const http_mod = http_dep.module("http");

    const main_mod = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "http", .module = http_mod }},
    });
    main_mod.link_libc = true;

    assertCryptoNative(http_dep.builder, "http");

    const http_tls = http_mod.import_table.get("tls") orelse
        @panic("consumer: http module has no tls import");
    const quic_io = http_mod.import_table.get("quic-io") orelse
        @panic("consumer: http module has no quic-io import");

    const quic_tls = findExportedTls(quic_io) orelse
        @panic("consumer: quic module graph has no tls package");
    if (http_tls != quic_tls) {
        describePackage(http_tls.owner, "http's tls", b);
        describePackage(quic_tls.owner, "quic's tls", b);
        @panic("consumer: http and quic resolve different tls packages");
    }

    var packages: TlsPackages = .{};
    packages.add(main_mod.getGraph());
    if (packages.count == 0) {
        print("consumer: no tls package reached from the executable module graph\n", .{});
        @panic("consumer module graph has no tls package");
    }
    if (packages.count != 1) {
        print("consumer: expected exactly one tls package, found {d}\n", .{packages.count});
        packages.describe(b);
        @panic("consumer module graph has more than one tls package");
    }
    assertCryptoNative(quic_io.owner, "quic");
    assertCryptoNative(packages.owners[0], "tls");

    const exe = b.addExecutable(.{
        .name = "http-crypto-consumer",
        .root_module = main_mod,
    });
    b.installArtifact(exe);
}
EOF

cat >"$consumer/main.zig" <<'EOF'
const std = @import("std");
const mem = std.mem;
const print = std.debug.print;
const http = @import("http");

pub fn main() !void {
    const chosen = http.encoding.negotiate("gzip;q=0.5, br", &.{ "gzip", "br" }) orelse
        return error.NoEncoding;
    if (!mem.eql(u8, chosen, "br")) return error.UnexpectedEncoding;
    if (!@hasDecl(http.tls.client.Connection, "init")) return error.MissingTlsClient;
    if (!@hasDecl(http.tls.client.Connection, "peerAlert")) return error.MissingTlsPeerAlert;
    if (!@hasDecl(http.h3.engine.quic, "Engine")) return error.MissingH3Engine;
    print("http crypto consumer: ok\n", .{});
}
EOF

cat >"$consumer/build.zig.zon" <<EOF
.{
    .name = .http_crypto_consumer,
    .version = "0.0.0",
    .fingerprint = 0x5b87841a1a2b3c4d,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .http = .{ .path = "$relative_repo" },
    },
    .paths = .{ "build.zig", "build.zig.zon", "main.zig" },
}
EOF

(
    cd "$consumer"
    zig build -Dcrypto=native --cache-dir "$tmp/cache" --summary all
)

artifact="$consumer/zig-out/bin/http-crypto-consumer"
if [ ! -x "$artifact" ]; then
    echo "the consumer build did not produce $artifact" >&2
    exit 1
fi
output=$("$artifact" 2>&1)
if [ "$output" != "http crypto consumer: ok" ]; then
    echo "the consumer artifact printed unexpected output: $output" >&2
    exit 1
fi

echo "http consumer built with -Dcrypto=native and one tls package in its module graph"
