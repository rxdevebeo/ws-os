use std::sync::Mutex;
use wsos_manifest::signals::Policy;

static POLICIES: Mutex<Vec<(String, Policy)>> = Mutex::new(Vec::new());

pub fn policy(name: &str) -> Policy {
    POLICIES
        .lock()
        .unwrap()
        .iter()
        .find(|(n, _)| n == name)
        .map_or_else(|| Policy::default_of(name), |(_, p)| *p)
}

pub fn set(name: &str, policy: Policy) {
    let mut policies = POLICIES.lock().unwrap();
    if let Some((_, existing)) = policies.iter_mut().find(|(n, _)| n == name) {
        *existing = policy;
    } else {
        policies.push((name.to_owned(), policy));
    }
}

pub fn reset() {
    POLICIES.lock().unwrap().clear();
}
