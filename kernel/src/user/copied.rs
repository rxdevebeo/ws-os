//! Буфер, через который вызов копирует содержимое файла.

use core::ops::{Deref, DerefMut};

/// Копия секрета затирается, как и само значение, а не остаётся в
/// освобождённой куче ядра (аудит 2026-12-28, S-1).
pub struct Copied<T: DerefMut<Target = [u8]>> {
    data: T,
    secret: bool,
}

impl<T: DerefMut<Target = [u8]>> Copied<T> {
    pub fn new(data: T, secret: bool) -> Self {
        Self { data, secret }
    }
}

impl<T: DerefMut<Target = [u8]>> Deref for Copied<T> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl<T: DerefMut<Target = [u8]>> DerefMut for Copied<T> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl<T: DerefMut<Target = [u8]>> Drop for Copied<T> {
    fn drop(&mut self) {
        if self.secret {
            wsos_vault::Zeroize::zeroize(&mut *self.data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Память, которая при возврате в кучу показывает, что в ней осталось.
    struct Freed<'a>(Vec<u8>, &'a RefCell<Vec<u8>>);

    impl Deref for Freed<'_> {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            &self.0
        }
    }

    impl DerefMut for Freed<'_> {
        fn deref_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    impl Drop for Freed<'_> {
        fn drop(&mut self) {
            *self.1.borrow_mut() = self.0.clone();
        }
    }

    fn left(secret: bool) -> Vec<u8> {
        let left = RefCell::default();
        let mut b = Copied::new(Freed(vec![0; 6], &left), secret);
        b.copy_from_slice(b"secret");
        assert_eq!(&b[..], b"secret");
        drop(b);
        left.into_inner()
    }

    #[test]
    fn a_copy_of_a_secret_is_wiped_before_its_memory_is_freed() {
        assert_eq!(left(true), [0; 6]);
        // Обычные данные не трогают: чтение файлов за это не платит.
        assert_eq!(left(false), b"secret");
    }
}
