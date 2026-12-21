//! Области памяти процесса WS-OS и его таблицы страниц.
//!
//! - [`UserAddr`], [`Pages`] — проверенные адреса и диапазоны на границе ядра
//!   и программы: построить их без проверки нельзя.
//! - [`Areas`] — упорядоченный список непересекающихся областей с правами и
//!   источником страниц: вставка (как `MAP_FIXED`), удаление (`munmap`),
//!   смена прав (`mprotect`), поиск свободного места (`mmap` без адреса).
//! - [`buddy`] — свободные кадры машины блоками, которые склеиваются.
//! - [`tables`] — таблицы страниц нижней половины; саму память читает и пишет
//!   вызывающий.
//!
//! Ядро (`kernel/src/user/vm.rs`) после изменения списка областей обновляет
//! таблицы. Крейт не выделяет память молча: рост списка
//! спрашивает разрешение у вызывающего (`heap`), отказ — [`AreaError::NoMemory`]
//! без изменений. Так ядро не паникует при нехватке кучи, а фаззер проверяет
//! и этот путь (`check`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod areas;
pub mod buddy;
mod pages;
pub mod tables;

#[cfg(any(test, feature = "check"))]
pub mod check;
#[cfg(any(test, feature = "check"))]
pub mod check_buddy;
#[cfg(any(test, feature = "check"))]
pub mod check_tables;

#[cfg(kani)]
mod proofs;

pub use areas::{Area, AreaError, Areas, Prot, Source};
pub use pages::{PAGE_SIZE, Pages, USER_END, UserAddr, round_up};
