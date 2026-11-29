//! HTTP/3 engines over a transport. `quic` is the server and `quic_client`
//! the client, both over `quic-io`.

pub const quic = @import("quic.zig");
pub const quic_client = @import("quic_client.zig");

test {
    _ = quic;
    _ = quic_client;
}
