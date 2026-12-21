//! Номера вызовов профиля: `cargo run -p wsos-manifest --example profile -- bun`
//! (для `tools/audit.py --trace`: сравнение трассы новой версии с профилем).

fn main() {
    let name = std::env::args().nth(1).expect("usage: profile NAME");
    let p = wsos_manifest::Profile::named(&name, false).unwrap_or_else(|| {
        eprintln!("unknown profile {name}");
        std::process::exit(2);
    });
    let nums: Vec<String> = p.numbers().map(|n| n.to_string()).collect();
    println!("{}", nums.join(" "));
}
