# AGENTS.md

Working notes for AI coding agents in baskingspot/http.

## What this is

Pure HTTP field-value parsers: content negotiation, ranges, entity tags, dates, and media types. v0.1.0 is the first tag; the public API moves with semver.

## Environment

Zig 0.17. The flake is the tool contract, from `baskingspot/nix`: direnv loads the dev shell from `.envrc`, which provides Zig 0.17 from the flake. Nothing comes from the system PATH. `ziglint`, `gopls`, `h2spec`, `nghttp2`, OpenSSL, and `pkg-config` come from the same shell. The shell is already in it, so run commands directly. For another directory's dev shell, use `direnv exec <dir> <command>`. The justfile is the command interface: `just check` runs the suite in the current shell, `just test` and `just lint` do one thing, and `just ci` is the full gate. Run `just fmt` before you commit.

## Design

- Pure functions over bytes. The parser has no `std.Io`, no allocator, no
  server types, and no dependency on `compress`. A parser takes a slice and
  returns borrowed slices or fills caller-owned storage; a list parser is an
  iterator. The writer takes a caller-owned `*std.Io.Writer` as a sink; it never
  creates, flushes, or closes one.
- No server in the parser modules and no `std.http` message types. The parsers
  import no socket and no allocator. `h1.ServerConn` and `h2.Session` are the
  sans-I/O connection state machines; `src/h1/engine/blocking.zig` and
  `src/h2/engine/blocking.zig` are the blocking servers over `std.Io`.
  `src/h1/engine/readiness.zig` is the shared readiness loop; poll and epoll
  are its Linux backends and kqueue is its macOS backend. io_uring is
  separate. The parser modules still import no socket.
- One byte cursor. `src/Cursor.zig` is the file-as-struct `Cursor` every
  parser walks with; do not add a second one or a local position type. It
  knows nothing about error vocabularies, so `Incomplete` (h1) and `Truncated`
  (HPACK) stay with the parser. A list iterator with a delimiter is a
  different thing and may keep its own position.
- stdx is first-party, not third-party: when it already solves the problem
  (`fmt.atoi` for decimal parsing, `buffer`, `time`), use it instead of
  reimplementing the primitive here. The ban above is on `compress`, because a
  field-value parser has no business pulling in a codec.
- Tokens stay slices; do not freeze a registry in an enum. `encoding` returns
  the caller's own token, and the caller maps `deflate` to a zlib codec, `br`
  to brotli, and so on. The set is an open IANA registry (RFC 9110 §8.4.1,
  IETF Review), so an enum here is a release behind, and a non-exhaustive enum
  cannot carry an unknown string token.
- `Method` and `Status` are the exception to the token rule: they are caller
  vocabulary, and the wire value stays authoritative. `RequestHead.method_token`
  always holds the exact bytes, and `Status` is non-exhaustive so an unnamed
  three-digit code is still a value. Never let the enum replace the wire form.
- One module per field family or protocol head. The root exports namespaces:
  `pub const encoding = @import("encoding.zig");`.
- TLS is `http.tls`, part of the one `http` module. The readiness loop is
  generic over a byte transport; `src/h2/engine/transport/plain.zig` is h2c,
  and `src/h2/engine/transport/tls.zig` is the `tls_nonblocking` path. The
  h1/h2 engines import no TLS, but the package carries the tls dependency for
  `http.tls`. It follows tls's crypto backend default; `-Dcrypto` selects
  `auto`, `native`, `openssl`, `aws-lc`, or `boringssl` and forks the tls
  package. A consumer that also depends on tls must pass the same backend.
  `http.tls` does not use tls's C ABI. Keep the transport seam generic; do not
  add a `?TlsConfig` to the core readiness config.
- Tests cite the RFC section they pin. Every parser gets hostile-input cases;
  a parser with a loop gets a fuzz target.

## Rules

- Commit messages are one line, `area: summary`, and every commit is signed. Do not rewrite pushed history.
- Gate commands on their exit codes, and claim only what you ran.
- Format with `zig fmt` and lint with `ziglint`. `just fmt` and `just lint` run both.
- This repo's GitHub settings come from `baskingspot/.github`, with `just settings`. Do not change them by hand.
- To graduate the project, follow the `baskingspot-new-repo` skill: logos, a real README, and the audit passing.

## Changelog

`CHANGELOG.md` is one file, Keep a Changelog format, newest first. Add a bullet
under `## [Unreleased]` in the same change that alters something a user can
notice: the public API, expected behavior, performance a benchmark row would
show, a supported backend, or the build requirements. Docs, CI, and internal
refactors do not need one unless they change how someone uses the package.

Write from the user's side: what changed, and what they must do about it. Name
the symbol, flag, or error. One line, under Added, Changed, Fixed, or Removed.

To release:

1. Run `release-prep.py VERSION` with the script from `baskingspot/.github`.
2. Review the diff.
3. Commit the change with a signature.
4. Push the commit.
5. Run `gh workflow run release.yml -f version=X.Y.Z`.
6. Do not tag by hand.

The workflow changes no files and creates no commit. It requires the version in
the changelog.
