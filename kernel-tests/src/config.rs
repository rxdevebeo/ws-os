pub fn ssh_port() -> u16 {
    22
}
pub const MAX_CONNECTIONS: usize = 8;
pub const CACHE_SIZE_MIB: usize = 32;
pub const CACHE_READ_AHEAD_KIB: usize = 64;
pub const RX_GROW: usize = 256 * 1024;
pub const RX_WIDE: usize = 8192 * 1024;
pub const RX_SHARED: usize = 2048 * 1024;
pub const RX_WIDE_TOTAL: usize = 16 << 20;
pub const TX_GROW: usize = 512 * 1024;
pub const TX_WIDE: usize = 1280 * 1024;
pub const TX_FULL: bool = true;
pub const GATEWAY_SLOTS: usize = 128;

pub fn gateway_conns() -> usize {
    1024
}
