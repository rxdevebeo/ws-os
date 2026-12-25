//! Сеть ядра, какой её видят драйверы: сами драйверы и перечень карт — файлы
//! ядра, вместо адаптера — `rig.rs`.

pub(crate) const QUEUE_SIZE: usize = 256;

pub mod device {
    pub const TSO: bool = true;
}

#[path = "../../../kernel/src/net/ena.rs"]
pub mod ena;
#[allow(unused_variables)]
#[path = "../../../kernel/src/net/nic.rs"]
pub mod nic;
