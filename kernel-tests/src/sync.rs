use core::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Обычный мьютекс хоста вместо спинлока с запретом прерываний.
pub struct IrqMutex<T>(Mutex<T>);

impl<T> IrqMutex<T> {
    pub const fn new(_name: &'static str, value: T) -> Self {
        Self(Mutex::new(value))
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub fn _unused(_: IpAddr) {}
