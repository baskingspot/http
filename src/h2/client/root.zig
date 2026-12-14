//! HTTP/2 client adapters.

const connection = @import("connection.zig");

pub const Client = @import("client.zig").Client;
pub const Close = connection.Close;
pub const Connection = connection.Connection;
pub const DataLease = connection.DataLease;
pub const Event = connection.Event;
pub const Options = connection.Options;
pub const Request = connection.Request;
pub const Stream = connection.Stream;
pub const Driver = @import("driver.zig").Driver;
pub const mux = @import("mux.zig");

test {
    _ = Client;
    _ = mux;
    _ = Driver;
    _ = Connection;
    _ = Stream;
    _ = DataLease;
    _ = Event;
    _ = Close;
    _ = Request;
    _ = Options;
}
