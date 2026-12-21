use wsos_manifest::tls::probe::{
    ALERT_PROTOCOL_VERSION, Answer, MAX_RESPONSE, probe_client_hello, probe_response,
};

fn record(kind: u8, body: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&[kind, 3, 3]);
    out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
}

fn client_hello_extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let suites_len = usize::from(u16::from_be_bytes([hello[44], hello[45]]));
    let at = 44 + 2 + suites_len + 2;
    let ext_len = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    assert_eq!(at + 2 + ext_len, hello.len());
    let mut exts = Vec::new();
    let mut pos = at + 2;
    while pos < hello.len() {
        let kind = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]));
        exts.push((kind, hello[pos + 4..pos + 4 + len].to_vec()));
        pos += 4 + len;
    }
    assert_eq!(pos, hello.len());
    exts
}

#[test]
fn client_hello_offers_tls12_and_optional_sni() {
    let random = [0x5a; 32];
    let hello = probe_client_hello(&random, Some("shop.example"));
    assert_eq!(&hello[..3], &[22, 3, 1]);
    let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
    assert_eq!(record_len + 5, hello.len());
    assert_eq!(hello[5], 1); // ClientHello
    let hs_len =
        (usize::from(hello[6]) << 16) | (usize::from(hello[7]) << 8) | usize::from(hello[8]);
    assert_eq!(hs_len + 9, hello.len());
    assert_eq!(&hello[9..11], &[3, 3]);
    assert_eq!(&hello[11..43], &random);
    assert_eq!(hello[43], 0); // пустой session_id
    let suites_len = usize::from(u16::from_be_bytes([hello[44], hello[45]]));
    assert_eq!(suites_len, 12);
    assert_eq!(&hello[46 + suites_len..48 + suites_len], &[1, 0]);

    let exts = client_hello_extensions(&hello);
    let kinds: Vec<u16> = exts.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds, [0x0000, 0x000a, 0x000b, 0x000d, 0x0017, 0xff01]);
    let sni = &exts[0].1;
    assert_eq!(
        &sni[..2],
        &u16::try_from("shop.example".len() + 3)
            .unwrap()
            .to_be_bytes()
    );
    assert_eq!(sni[2], 0); // host_name
    assert_eq!(
        &sni[3..5],
        &u16::try_from("shop.example".len()).unwrap().to_be_bytes()
    );
    assert_eq!(&sni[5..], b"shop.example");
    assert_eq!(exts[1].1, [0, 6, 0, 0x1d, 0, 0x17, 0, 0x18]);
    assert_eq!(exts[2].1, [1, 0]);
    assert_eq!(&exts[3].1[..2], &[0, 20]);
    assert_eq!(exts[3].1.len(), 22);
    assert_eq!(exts[4].1, []);
    assert_eq!(exts[5].1, [0]);

    let no_sni = probe_client_hello(&random, None);
    assert!(
        !client_hello_extensions(&no_sni)
            .iter()
            .any(|(kind, _)| *kind == 0)
    );
    let too_long = "a".repeat(256);
    for name in [Some(""), Some("*.shop.example"), Some(too_long.as_str())] {
        let ext = client_hello_extensions(&probe_client_hello(&random, name));
        assert!(
            !ext.iter().any(|(kind, _)| *kind == 0),
            "SNI must be omitted for {name:?}"
        );
    }
    let edge = "a".repeat(255);
    let ext = client_hello_extensions(&probe_client_hello(&random, Some(edge.as_str())));
    assert_eq!(ext[0].1[..5], [1, 2, 0, 0, 255]);
    assert_eq!(&ext[0].1[5..], edge.as_bytes());
}

#[test]
fn server_hello_and_certificate_message_errors() {
    let hello = [2u8, 0, 0, 2, 3, 3];
    let certificate = [11u8, 0, 0, 8, 0, 0, 5, 0, 0, 2, 0x30, 0];
    let mut response = Vec::new();
    record(22, &certificate, &mut response);
    assert_eq!(
        probe_response(&response),
        Err("unexpected handshake message before the certificate")
    );

    for server_hello in [
        &[2u8, 0, 0, 2, 3, 1][..], // TLS 1.1
        &[2u8, 0, 0, 0][..],       // пустое тело
    ] {
        let mut response = Vec::new();
        record(22, server_hello, &mut response);
        assert_eq!(
            probe_response(&response),
            Err("the server did not choose TLS 1.2")
        );
    }

    let mut response = Vec::new();
    record(22, &hello, &mut response);
    record(22, &[14, 0, 0, 0], &mut response);
    assert_eq!(
        probe_response(&response),
        Err("unexpected handshake message before the certificate")
    );

    for (body, expected) in [
        (&[0u8, 0, 0, 0, 0][..], "empty Certificate message"), // короче 6 байт
        (&[0u8, 0, 0, 0, 0, 0][..], "empty Certificate message"), // сертификат длиной 0
        (&[0u8, 0, 1, 0, 0, 5, 0x30][..], "bad Certificate message"), // длиннее сообщения
    ] {
        let mut message = vec![11u8];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(body);
        let mut response = Vec::new();
        record(22, &hello, &mut response);
        record(22, &message, &mut response);
        assert_eq!(probe_response(&response), Err(expected), "{body:?}");
    }
}

#[test]
fn response_record_framing_and_alerts() {
    for version in [[22u8, 2, 3, 0, 0], [22, 3, 3, 0x48, 0x01]] {
        assert_eq!(probe_response(&version), Err("not a TLS record"));
    }
    // Неполная запись и неполное рукопожатие ждут продолжения.
    assert_eq!(probe_response(&[22, 3, 3, 0, 10, 1, 2, 3]), Ok(None));
    let mut response = Vec::new();
    record(22, &[2, 0, 0, 100, 3, 3], &mut response);
    assert_eq!(probe_response(&response), Ok(None));

    // Alert без двух байт описания — не alert, а неожиданная запись.
    for payload in [&[][..], &[2][..]] {
        let mut response = Vec::new();
        record(21, payload, &mut response);
        assert_eq!(
            probe_response(&response),
            Err("unexpected TLS record before the certificate")
        );
    }
    for kind in [20u8, 23] {
        let mut response = Vec::new();
        record(kind, &[], &mut response);
        assert_eq!(
            probe_response(&response),
            Err("unexpected TLS record before the certificate")
        );
    }

    // Пустая запись рукопожатия не мешает следующим; повтор ServerHello
    // разрешён до Certificate.
    let hello = [2u8, 0, 0, 2, 3, 3];
    let certificate = [11u8, 0, 0, 8, 0, 0, 5, 0, 0, 2, 0x30, 0];
    let mut response = Vec::new();
    record(22, &[], &mut response);
    record(22, &hello, &mut response);
    record(22, &[&hello[..], &certificate[..]].concat(), &mut response);
    assert_eq!(
        probe_response(&response),
        Ok(Some(Answer::Certificate(vec![0x30, 0])))
    );
}

#[test]
fn certificate_across_two_tls_records() {
    let hello = [2, 0, 0, 2, 3, 3];
    // One opaque DER payload. Certificate validation is separate from framing.
    let certificate = [11, 0, 0, 8, 0, 0, 5, 0, 0, 2, 0x30, 0];
    let mut response = Vec::new();
    record(22, &[&hello[..], &certificate[..2]].concat(), &mut response);
    record(22, &certificate[2..], &mut response);
    for n in 0..response.len() {
        assert_eq!(probe_response(&response[..n]), Ok(None), "prefix {n}");
    }
    assert_eq!(
        probe_response(&response),
        Ok(Some(Answer::Certificate(vec![0x30, 0])))
    );
}

#[test]
fn alert_and_unexpected_record() {
    let mut response = Vec::new();
    record(21, &[2, ALERT_PROTOCOL_VERSION], &mut response);
    assert_eq!(
        probe_response(&response),
        Ok(Some(Answer::Alert(ALERT_PROTOCOL_VERSION)))
    );
    assert_eq!(
        probe_response(b"HTTP/1.1 200 OK\r\n"),
        Err("not a TLS record")
    );

    response.clear();
    record(23, &[], &mut response);
    assert_eq!(
        probe_response(&response),
        Err("unexpected TLS record before the certificate")
    );
}

#[test]
fn probe_bounds_the_wait_for_certificate() {
    let mut response = Vec::new();
    let body = vec![0; 16_384 - 5];
    for i in 0..4 {
        let mut fragment = body.clone();
        if i == 0 {
            // An incomplete handshake message spanning all four records.
            fragment[..4].copy_from_slice(&[2, 1, 0, 0]);
        }
        record(22, &fragment, &mut response);
    }
    assert_eq!(response.len(), MAX_RESPONSE);
    assert_eq!(probe_response(&response), Ok(None));
    response.push(22);
    assert_eq!(
        probe_response(&response),
        Err("no certificate in the first 64 KiB")
    );
}
