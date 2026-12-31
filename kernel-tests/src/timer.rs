/// Срок в тестах не наступает.
pub async fn sleep_until(_us: u64) {
    core::future::pending().await
}
