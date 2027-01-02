//! Shared HTTP client types and adapters.

pub const Method = @import("../method.zig").Method;
pub const Url = @import("../uri.zig").Url;
pub const BufferedWriter = @import("buffered_writer.zig").BufferedWriter;
pub const common = @import("common.zig");
pub const Body = common.Body;
pub const BodyError = common.BodyError;
pub const BodyResult = common.BodyResult;
pub const BodyStep = common.BodyStep;
pub const BodyStepError = common.BodyStepError;
pub const BodyWriteError = common.BodyWriteError;
pub const BodyWriter = common.BodyWriter;
pub const Config = common.Config;
pub const GoAway = common.GoAway;
pub const Local = common.Local;
pub const Outcome = common.Outcome;
pub const Protocol = common.Protocol;
pub const ReadCause = common.ReadCause;
pub const Request = common.Request;
pub const Response = common.Response;
pub const ResponseHead = common.ResponseHead;
pub const Scheme = common.Scheme;
pub const Client = @import("dispatch.zig").Client;
pub const Options = @import("dispatch.zig").Options;
pub const RequestOptions = @import("dispatch.zig").RequestOptions;
pub const frame_queue = @import("frame_queue.zig");
pub const plain = @import("plain.zig");
pub const ProxyEnv = @import("proxy_env.zig").ProxyEnv;
pub const transport = @import("transport.zig");

test {
    _ = common;
    _ = Client;
    _ = ProxyEnv;
    _ = Url;
    _ = transport;
    _ = BufferedWriter;
    _ = plain;
    _ = @import("../uri.zig");
    _ = frame_queue;
}
