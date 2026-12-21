//! Общее состояние процесса с одним потоком.

use core::cell::{RefCell, RefMut};

pub struct Local<T>(RefCell<T>);

// SAFETY: поток в процессе один, обработчиков сигналов нет: обращений из
// другого потока не бывает, а вложенное отвергнет RefCell.
unsafe impl<T> Sync for Local<T> {}

impl<T> Local<T> {
    pub const fn new(value: T) -> Self {
        Self(RefCell::new(value))
    }

    pub fn get(&self) -> RefMut<'_, T> {
        self.0.borrow_mut()
    }
}
