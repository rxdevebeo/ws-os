//! Действия, о которых решает человек:
//! предложение одной команды и план из нескольких.
//!
//! Здесь — разбор, проверка и очередь; выполняет ядро (`proposals.rs`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod plan;
pub mod proposals;

/// Видимый знак, который не изменит соседние: без управляющих символов и
/// переключателей направления письма.
pub fn visible(c: char) -> bool {
    c == ' ' || c.is_ascii_graphic() || c.is_alphanumeric()
}

/// Чужой текст для показа: не длиннее `max` знаков, непоказуемое — `?`.
pub fn shown(text: &str, max: usize) -> alloc::string::String {
    text.trim()
        .chars()
        .take(max)
        .map(|c| if visible(c) || c == '\n' { c } else { '?' })
        .collect()
}
