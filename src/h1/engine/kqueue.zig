//! A kqueue(2)-based HTTP/1 server engine.
//!
//! The readiness loop is shared with poll and epoll; this module supplies the
//! Darwin transport edge and the kqueue registration and wait backend.

const Wait = @import("../../transport/wait_kqueue.zig").Wait;
const readiness = @import("readiness.zig");

pub const Config = readiness.Config;
pub const Exchange = readiness.Exchange;
pub const Handler = readiness.Handler;
pub const PolicyContext = readiness.PolicyContext;
pub const PolicyResponse = readiness.PolicyResponse;

pub const Server = readiness.Server(Wait);
