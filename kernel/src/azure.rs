//! Отчёт Azure о готовности (`wsos_hyperv::azure`): без него Azure считает
//! машину не запущенной и перезагружает её. Отправляется на каждой загрузке
//! машины Hyper-V, когда есть сеть; на Hyper-V вне Azure сервера нет, и
//! попытки кончаются через [`GIVE_UP_US`].

use crate::firstboot::cloud_request;
use crate::time::uptime_us;
use alloc::string::{String, ToString};
use core::net::{IpAddr, SocketAddr};
use wsos_hyperv::azure::{self, GoalState, Ready};

const GIVE_UP_US: u64 = 15 * 60 * 1_000_000;
const FIRST_PAUSE_MS: u64 = 2_000;
const MAX_PAUSE_MS: u64 = 60_000;

/// Запускает задачу отчёта, если ядро подключено к шине VMBus.
pub fn spawn() {
    if !crate::vmbus::active() {
        return;
    }
    crate::executor::spawn(async {
        let started = uptime_us();
        let mut pause = FIRST_PAUSE_MS;
        let mut last = String::new();
        loop {
            match report().await {
                Ok(incarnation) => {
                    log!("azure", "reported ready (goal state incarnation {incarnation})");
                    return;
                }
                Err(why) => {
                    if why != last {
                        log!("azure", "not reported ready yet: {why}");
                        last = why;
                    }
                }
            }
            if uptime_us() - started > GIVE_UP_US {
                log!("azure", "no wire server: not Azure, or its network is down; not reported");
                return;
            }
            crate::timer::sleep_ms(pause).await;
            pause = (pause * 2).min(MAX_PAUSE_MS);
        }
    });
}

async fn report() -> Result<String, String> {
    let to = SocketAddr::new(IpAddr::from(azure::WIRE_SERVER), 80);
    let (status, body) =
        cloud_request(to, "wire server", "GET", azure::GOAL_STATE, azure::HEADERS, b"").await?;
    if status != 200 {
        return Err(alloc::format!("goal state: status {status}"));
    }
    let xml = core::str::from_utf8(&body).map_err(|_| "goal state: not text".to_string())?;
    let goal = GoalState::parse(xml).ok_or("goal state: no container or instance")?;
    let headers = alloc::format!("{}Content-Type: {}\r\n", azure::HEADERS, azure::CONTENT_TYPE);
    let ready = Ready(&goal).to_string();
    let (status, _) =
        cloud_request(to, "wire server", "POST", azure::HEALTH, &headers, ready.as_bytes()).await?;
    if !(200..300).contains(&status) {
        return Err(alloc::format!("health report: status {status}"));
    }
    Ok(goal.incarnation.to_string())
}
