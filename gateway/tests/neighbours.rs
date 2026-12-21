//! Заголовки программы не действуют на соседние поддомены.

use wsos_gateway::neighbours::Neighbours;

const HEAD: &str = "HTTP/1.1 200 OK\r\nstrict-transport-security: max-age=600; IncludeSubDomains ;preload\r\nClear-Site-Data: \"cookies\"\r\nX-Clear-Site-Data: 1\r\n\r\nClear-Site-Data: body\r\n";

fn strip(below: bool, beside: bool, head: &str) -> String {
    let mut h = head.as_bytes().to_vec();
    Neighbours { below, beside }.strip(&mut h);
    String::from_utf8(h).unwrap()
}

#[test]
fn strips_only_what_reaches_neighbours() {
    assert_eq!(strip(false, false, HEAD), HEAD);
    assert_eq!(
        strip(true, true, HEAD),
        "HTTP/1.1 200 OK\r\nstrict-transport-security: max-age=600\r\nX-Clear-Site-Data: 1\r\n\r\nClear-Site-Data: body\r\n"
    );
    assert_eq!(
        strip(false, true, HEAD),
        HEAD.replace("Clear-Site-Data: \"cookies\"\r\nX-", "X-")
    );
    let plain = "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1\r\n\r\n";
    assert_eq!(strip(true, true, plain), plain);
    // Два заголовка подряд и директива в начале.
    assert_eq!(
        strip(
            true,
            true,
            "HTTP/1.1 200 OK\r\nClear-Site-Data: \"*\"\r\nclear-site-data: \"*\"\r\nStrict-Transport-Security: includeSubDomains; max-age=1\r\n\r\n"
        ),
        "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1\r\n\r\n"
    );
}
