//! Части процесса HTTP, которым системные вызовы не нужны: куча, задачи, свободные каналы.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod heap;
pub mod local;
pub mod pool;
pub mod task;
