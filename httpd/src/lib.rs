//! Части процесса HTTP, которым системные вызовы не нужны: куча, задачи, свободные каналы.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(test)]
extern crate self as wsos_httpd;

// Кэш — часть программы, а не библиотеки: здесь он собран для своих тестов, с
// часами и ядром из `fake`.
#[cfg(test)]
#[allow(dead_code)]
mod cache;
#[cfg(test)]
mod fake;
#[cfg(test)]
use fake::{clock, counts, sys};

pub mod heap;
pub mod local;
pub mod pool;
pub mod task;
