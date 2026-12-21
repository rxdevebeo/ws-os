// Программы — обычные статические ELF для Linux x86-64 без libc: точка входа
// `_start`, системные вызовы инструкцией `syscall`. Собираются под
// x86_64-unknown-none (тот же компилятор, что и ядро), без PIE, с адреса
// 0x400000 — как классический статический исполняемый файл Linux.
fn main() {
    println!("cargo:rustc-link-arg-bins=--no-pie");
    println!("cargo:rustc-link-arg-bins=--image-base=0x400000");
    println!("cargo:rustc-link-arg-bins=-e_start");
}
