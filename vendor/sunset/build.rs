fn main() {
    // WSOS: нейтральная строка версии вместо "SSH-2.0-Sunset-{версия}" —
    // баннер не называет реализацию и её версию сканерам (vendor/README.md).
    let sunset_ssh_ident = String::from("SSH-2.0-Server");
    println!("cargo::rustc-env=SUNSET_SSH_IDENT={sunset_ssh_ident}");
}
