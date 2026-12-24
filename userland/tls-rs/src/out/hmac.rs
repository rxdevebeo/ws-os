//! Подпись запроса ключом HMAC или закрытым (`[hmac.ИМЯ]` в правилах): биржи, платёжные
//! системы и другие API, где подписан текст из времени, метода, пути и тела.
//! У каждого он свой, поэтому задан образцом. Ключ с запросом не уходит.

use super::aws::{encoded, hex};
use super::policy::{Hash, Hmac, How, Place};
use super::signer;
use crate::https::Res;
use ring::hmac;
use std::time::{Duration, SystemTime};
use wsos_manifest::keys::{base64_decode, base64_encode};
use wsos_manifest::tls::civil_from_days;

/// Запись ключа и подписи.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Text,
    Hex,
    Base64,
}

/// Что стоит в образце.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Text(String),
    Time,
    Method,
    /// Путь вместе со строкой запроса.
    Path,
    /// Строка запроса без `?`.
    Query,
    Body,
    Secret(String),
}

/// Образец: `{time}`, `{method}`, `{path}`, `{query}`, `{body}`, остальное в
/// скобках — имена секретов.
pub fn parse(text: &str, is_secret: impl Fn(&str) -> bool) -> Option<Vec<Part>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((before, tail)) = rest.split_once('{') {
        let (name, after) = tail.split_once('}')?;
        if before.contains('}') {
            return None;
        }
        if !before.is_empty() {
            out.push(Part::Text(before.into()));
        }
        out.push(match name {
            "time" => Part::Time,
            "method" => Part::Method,
            "path" => Part::Path,
            "query" => Part::Query,
            "body" => Part::Body,
            name if is_secret(name) => Part::Secret(name.into()),
            _ => return None,
        });
        rest = after;
    }
    if rest.contains('}') {
        return None;
    }
    if !rest.is_empty() {
        out.push(Part::Text(rest.into()));
    }
    Some(out)
}

/// Момент подписи в записи, которую ждёт поставщик.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    Seconds,
    Millis,
    /// `2026-12-22T09:08:57.715Z`.
    Iso,
}

impl Clock {
    /// Время из запроса; [`Clock::Iso`] сюда не доходит — его нет в правилах.
    pub fn read(self, n: u64) -> Duration {
        match self {
            Clock::Millis => Duration::from_millis(n),
            Clock::Seconds | Clock::Iso => Duration::from_secs(n),
        }
    }

    fn show(self, now: Duration) -> String {
        let s = now.as_secs();
        match self {
            Clock::Seconds => s.to_string(),
            Clock::Millis => now.as_millis().to_string(),
            Clock::Iso => {
                let (year, month, day) = civil_from_days((s / 86400).cast_signed());
                format!(
                    "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
                    s / 3600 % 24,
                    s / 60 % 60,
                    s % 60,
                    now.subsec_millis()
                )
            }
        }
    }
}

pub fn now() -> Duration {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
}

/// Адрес и заголовки с подписью; `secret` читает секрет по имени.
pub fn sign(
    h: &Hmac,
    secret: impl Fn(&str) -> Res<String>,
    now: Duration,
    method: &str,
    url: String,
    body: &[u8],
) -> Res<(String, Vec<(String, String)>)> {
    let time = h.time.show(now);
    let mut url = url;
    let add = |url: &mut String, field: &str| {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(field);
    };
    // Время в строке запроса подписывается вместе с ней.
    if let Some(name) = &h.time_field {
        add(&mut url, &format!("{name}={time}"));
    }
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or("/");
    let render = |parts: &[Part]| -> Res<Vec<u8>> {
        let mut out = Vec::new();
        for part in parts {
            match part {
                Part::Text(t) => out.extend_from_slice(t.as_bytes()),
                Part::Time => out.extend_from_slice(time.as_bytes()),
                Part::Method => out.extend_from_slice(method.as_bytes()),
                Part::Path => out.extend_from_slice(path.as_bytes()),
                Part::Query => {
                    let query = path.split_once('?').map_or("", |(_, q)| q);
                    out.extend_from_slice(query.as_bytes());
                }
                Part::Body => out.extend_from_slice(body),
                Part::Secret(name) => out.extend_from_slice(secret(name)?.as_bytes()),
            }
        }
        Ok(out)
    };
    let key = secret(&h.secret)?;
    let text = render(&h.text)?;
    let tag = match h.how {
        How::Key(algorithm) => signer::sign(algorithm, &h.secret, &key, &text)?,
        How::Hmac(form, hash) => {
            let key = match form {
                Form::Text => Some(key.into_bytes()),
                Form::Base64 => base64_decode(&key),
                Form::Hex => unhex(&key),
            }
            .ok_or_else(|| {
                format!("secret {}: the key is not in the form named in key", h.secret)
            })?;
            let hash = match hash {
                Hash::Sha256 => hmac::HMAC_SHA256,
                Hash::Sha512 => hmac::HMAC_SHA512,
            };
            hmac::sign(&hmac::Key::new(hash, &key), &text).as_ref().to_vec()
        }
    };
    let tag = match h.output {
        Form::Base64 => base64_encode(&tag, true),
        _ => hex(&tag),
    };
    let mut headers = Vec::new();
    for (name, value) in &h.headers {
        let value = String::from_utf8(render(value)?).map_err(|_| "headers: not UTF-8")?;
        headers.push((name.clone(), value));
    }
    match &h.place {
        Place::Header(name, value) => headers.push((name.clone(), value.replace("{}", &tag))),
        Place::Query(name) => {
            let tag = encoded(&tag);
            add(&mut url, &format!("{name}={tag}"));
        }
    }
    Ok((url, headers))
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u32> = text
        .chars()
        .map(|c| c.to_digit(16))
        .collect::<Option<_>>()?;
    let (pairs, rest) = digits.as_chunks::<2>();
    rest.is_empty()
        .then(|| pairs.iter().map(|[a, b]| (a * 16 + b) as u8).collect())
}

#[cfg(test)]
mod tests {
    use super::super::policy::Policy;
    use super::*;

    fn hmac_of(rules: &str) -> Hmac {
        let text = format!(
            "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[hmac.h]\nsecret = \"k\"\n{rules}\n[channel.c]\nto = \"https://a.test/x\"\nhmac = \"h\"\noverflow = \"refuse\"\nper_day = 1\n"
        );
        let p = Policy::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        p.channels[0].hmac.clone().unwrap()
    }

    /// Пример из документации Binance: подпись в строке запроса.
    /// Закрытый ключ: подписан тот же текст, что и у HMAC.
    #[test]
    fn a_private_key_signs_the_request() {
        let h = hmac_of("algorithm = \"ed25519\"\ntext = \"{time}{method}{path}{body}\"\nheader = \"X-Sign: {}\"\noutput = \"base64\"");
        // Ключ и подпись посчитаны Python (cryptography).
        let pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n-----END PRIVATE KEY-----\n";
        let (url, headers) = sign(
            &h,
            |_| Ok(pem.into()),
            Duration::from_secs(1000),
            "POST",
            "https://a.test/x?y=1".into(),
            b"{}",
        )
        .unwrap();
        assert_eq!(url, "https://a.test/x?y=1");
        assert_eq!(headers, [("X-Sign".to_string(), "Dmh0HEPwHgXOuH2Aw8AWjjx6j96Q7tzuXO8ugDsKMZ8E9qiE7gcRbpEaLO4qQgdV+S2dvZ1l7MOvJge4Dp6NAA==".to_string())]);
    }

    #[test]
    fn a_query_is_signed_with_its_time() {
        let h = hmac_of(
            "text = \"{query}\"\ntime = \"ms\"\ntime_field = \"timestamp\"\nquery = \"signature\"",
        );
        let key = "NhqPtmdSJYdKjVHjA7PZj4Mge3R5YNiP1e3UZjInClVN65XAbvqqM6A7H5fATj0j";
        let at = Duration::from_millis(1_499_827_319_559);
        let url = "https://a.test/api/v3/order?symbol=LTCBTC&side=BUY&type=LIMIT&timeInForce=GTC&quantity=1&price=0.1&recvWindow=5000";
        let (got, headers) = sign(&h, |_| Ok(key.into()), at, "POST", url.into(), b"").unwrap();
        assert_eq!(
            got,
            format!(
                "{url}&timestamp=1499827319559&signature=c8db56825ae71d6d79447849e617115f4a920fa2acdcab2b053c4b2838bd6b71"
            )
        );
        assert!(headers.is_empty());
        let (got, _) = sign(
            &h,
            |_| Ok(key.into()),
            at,
            "GET",
            "https://a.test/t".into(),
            b"",
        )
        .unwrap();
        assert!(got.starts_with("https://a.test/t?timestamp=1499827319559&signature="));
    }

    /// Время, метод, путь, чужой секрет и тело; эталон посчитан отдельно.
    #[test]
    fn a_template_covers_the_whole_request() {
        let h = hmac_of(
            "text = \"{time}{method}{path}{id}{body}\"\ntime = \"iso\"\nhash = \"sha512\"\nkey = \"base64\"\noutput = \"base64\"\nheader = \"X-Sign: v1={}\"\nheaders = [\"X-Time: {time}\", \"X-Id: {id}\"]",
        );
        let secret = |name: &str| {
            Ok(match name {
                "k" => "AAFrZXk=".to_string(),
                "id" => "id7".into(),
                _ => return Err("no".into()),
            })
        };
        let at = Duration::from_millis(1_499_827_319_559);
        let url = "https://a.test/api/v5/order?a=1";
        let (got, headers) = sign(&h, secret, at, "POST", url.into(), br#"{"x":1}"#).unwrap();
        assert_eq!(got, url);
        let want = [
            ("X-Time", "2017-07-12T02:41:59.559Z"),
            ("X-Id", "id7"),
            (
                "X-Sign",
                "v1=Ov8XLzwICpIUUTBSNyYFzdXn4jzmYtXRfYzFfayrJpfadiih8ErgEWkooJdMTzEoaX3NoxRS0FTHn3odqjSgsA==",
            ),
        ];
        assert_eq!(headers, want.map(|(n, v)| (n.to_string(), v.to_string())));
        // Ключ не в той записи — ошибка, а не подпись чем попало.
        assert!(sign(&h, |_| Ok("a".into()), at, "GET", url.into(), b"").is_err());
    }

    /// Ключ в шестнадцатеричной записи (пример 2 из RFC 4231), время в
    /// секундах; подпись base64 в строке запроса не портит адрес.
    #[test]
    fn a_hex_key_and_a_base64_signature_in_the_query() {
        let h = hmac_of(
            "text = \"{body}\"\nkey = \"hex\"\nheader = \"X-Sign: {}\"\nheaders = [\"X-Time: {time}\"]",
        );
        let at = Duration::from_millis(1_499_827_319_559);
        let url = "https://a.test/x";
        let body = b"what do ya want for nothing?";
        let key = |_: &str| Ok("4a656665".to_string());
        let (got, headers) = sign(&h, key, at, "POST", url.into(), body).unwrap();
        assert_eq!(got, url);
        let want = [
            ("X-Time", "1499827319"),
            (
                "X-Sign",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
        ];
        assert_eq!(headers, want.map(|(n, v)| (n.to_string(), v.to_string())));
        let e = sign(&h, |_| Ok("4a6".into()), at, "POST", url.into(), body).unwrap_err();
        assert!(e.starts_with("secret k: the key is not in the form"), "{e}");
        let gone = sign(
            &h,
            |n| Err(format!("secret {n}: gone")),
            at,
            "POST",
            url.into(),
            body,
        );
        assert_eq!(gone.unwrap_err(), "secret k: gone");

        let h = hmac_of("text = \"{method}?{query}\"\noutput = \"base64\"\nquery = \"sig\"");
        let url = "https://a.test/x?n=3".to_string();
        let (got, _) = sign(&h, |_| Ok("k".into()), at, "GET", url, b"").unwrap();
        assert_eq!(
            got,
            "https://a.test/x?n=3&sig=M%2BLwzx%2BvuEquc07Gt1DCiHo3shEJe%2FLUm5VwQux%2FAV0%3D"
        );
    }

    #[test]
    fn templates_are_checked() {
        let secret = |n: &str| n == "id";
        assert_eq!(
            parse("a{time}{id}", secret).unwrap(),
            [
                Part::Text("a".into()),
                Part::Time,
                Part::Secret("id".into())
            ]
        );
        for bad in ["{", "}", "a}{time}", "{time", "{}", "{no body}"] {
            assert!(parse(bad, secret).is_none(), "{bad}");
        }
        assert_eq!(unhex("0aFF"), Some(vec![10, 255]));
        assert_eq!((unhex("abc"), unhex("zz")), (None, None));
    }
}
