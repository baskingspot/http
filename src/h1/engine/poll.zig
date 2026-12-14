//! A poll(2)-based HTTP/1 server engine.
//!
//! The readiness loop is shared with epoll; this module supplies the poll(2)
//! registration and wait backend.

const Wait = @import("../../transport/wait_poll.zig").Wait;
const readiness = @import("readiness.zig");

pub const Config = readiness.Config;
pub const Exchange = readiness.Exchange;
pub const Handler = readiness.Handler;
pub const PolicyContext = readiness.PolicyContext;
pub const PolicyResponse = readiness.PolicyResponse;

pub const Server = readiness.Server(Wait);
