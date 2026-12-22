//! Подпись AWS Signature Version 4 (`[aws.ИМЯ]` в правилах): ключ AWS не
//! уходит с запросом, им подписан каждый запрос отдельно — метод, путь, поля,
//! заголовки и тело. Время берётся с часов машины: AWS терпит 15 минут.

use super::policy::Aws;
use crate::https::Res;
use ring::{digest, hmac};
use std::fmt::Write as _;
use wsos_manifest::tls::civil_from_days;

/// Заголовки, которые добавляет подпись.
pub const OWN: [&str; 3] = ["authorization", "x-amz-date", "x-amz-content-sha256"];
/// Его при роли машины добавляет тоже подпись.
pub const SESSION: &str = "x-amz-security-token";

/// Ключ AWS: постоянный или временный, от роли машины.
#[derive(Debug, Clone)]
pub struct Creds {
    pub id: String,
    pub secret: String,
    /// Есть у временного ключа и уходит с запросом.
    pub session: Option<String>,
}

/// Адрес, каким он должен уйти, и заголовки подписи. Подписаны все `headers`
/// и тип тела; `at` — секунды Unix.
pub fn sign(
    a: &Aws,
    key: &Creds,
    at: u64,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<(&str, &[u8])>,
) -> Res<(String, Vec<(String, String)>)> {
    let (scheme, rest) = url.split_once("://").ok_or("bad address")?;
    let (host, rest) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    // AWS раскрывает адрес и кодирует его заново по своим правилам. Уходит
    // сразу такая запись: подпись и запрос не разойдутся.
    let path = match path {
        "" => "/".to_string(),
        path => recoded(path, '/', false)?,
    };
    let mut fields = query
        .split('&')
        .filter(|f| !f.is_empty())
        .map(|f| {
            let (name, value) = f.split_once('=').unwrap_or((f, ""));
            Ok((recoded(name, '\0', true)?, recoded(value, '\0', true)?))
        })
        .collect::<Res<Vec<_>>>()?;
    fields.sort();
    let query: Vec<String> = fields.iter().map(|(n, v)| format!("{n}={v}")).collect();
    let query = query.join("&");

    let (year, month, day) = civil_from_days((at / 86400).cast_signed());
    let date = format!("{year:04}{month:02}{day:02}");
    let s = at % 86400;
    let time = format!("{date}T{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60);
    let content = hex(digest::digest(&digest::SHA256, body.map_or(&[][..], |(_, b)| b)).as_ref());

    let mut all: Vec<(String, String)> = headers
        .iter()
        .copied()
        .chain(body.map(|(kind, _)| ("content-type", kind)))
        .chain([
            ("host", host),
            ("x-amz-date", &time),
            ("x-amz-content-sha256", &content),
        ])
        .chain(key.session.as_deref().map(|t| (SESSION, t)))
        .map(|(n, v)| {
            let v: Vec<&str> = v.split(' ').filter(|w| !w.is_empty()).collect();
            (n.to_ascii_lowercase(), v.join(" "))
        })
        .collect();
    // Устойчиво: повторы одного заголовка остаются в порядке отправки.
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all.dedup_by(|next, first| {
        let same = next.0 == first.0;
        if same {
            first.1 = format!("{},{}", first.1, next.1);
        }
        same
    });
    let names: Vec<&str> = all.iter().map(|(n, _)| n.as_str()).collect();
    let names = names.join(";");
    // Все, кроме S3, кодируют путь ещё раз.
    let signed_path = if a.service == "s3" {
        path.clone()
    } else {
        path.split('/').map(encoded).collect::<Vec<_>>().join("/")
    };
    let mut text = format!("{method}\n{signed_path}\n{query}\n");
    for (name, value) in &all {
        let _ = writeln!(text, "{name}:{value}");
    }
    let _ = write!(text, "\n{names}\n{content}");

    let scope = format!("{date}/{}/{}/aws4_request", a.region, a.service);
    let text = hex(digest::digest(&digest::SHA256, text.as_bytes()).as_ref());
    let text = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{text}");
    let mut tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, format!("AWS4{}", key.secret).as_bytes()),
        date.as_bytes(),
    );
    for part in [&a.region, &a.service, "aws4_request", &text] {
        tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, tag.as_ref()),
            part.as_bytes(),
        );
    }
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={}",
        key.id,
        hex(tag.as_ref())
    );
    let query = if query.is_empty() {
        query
    } else {
        format!("?{query}")
    };
    let mut own = vec![
        ("X-Amz-Date".into(), time),
        ("X-Amz-Content-Sha256".into(), content),
        ("Authorization".into(), authorization),
    ];
    if let Some(session) = &key.session {
        own.push(("X-Amz-Security-Token".into(), session.clone()));
    }
    Ok((format!("{scheme}://{host}{path}{query}"), own))
}

/// Тело в обёртке AWS SDK (`aws-chunked`): части `РАЗМЕР[;подпись]`, за нулевой
/// — концовка с контрольной суммой. Остаются данные; подписи частей и концовка
/// отбрасываются: запрос шлюз подписывает сам, целиком. `None` — обёртка
/// испорчена.
pub fn unwrap(body: &mut Vec<u8>) -> Option<()> {
    /// Строка размера с подписью — около 90 байт.
    const LINE: usize = 512;
    let line = |body: &[u8], at: usize| {
        let rest = body.get(at..)?;
        let rest = &rest[..rest.len().min(LINE)];
        rest.windows(2).position(|w| w == b"\r\n")
    };
    let (mut from, mut to) = (0, 0);
    loop {
        let len = line(body, from)?;
        let head = &body[from..from + len];
        let size = head.split(|&b| b == b';').next()?;
        if size.is_empty() || size.len() > 8 || !size.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let size = usize::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()?;
        from += len + 2;
        if size == 0 {
            break;
        }
        let end = from.checked_add(size)?;
        if body.get(end..end + 2)? != b"\r\n" {
            return None;
        }
        body.copy_within(from..end, to);
        to += size;
        from = end + 2;
    }
    // Концовка: строки `имя:значение` до пустой; пустую ставят не все.
    while from < body.len() {
        let len = line(body, from)?;
        if len != 0 && !body[from..from + len].contains(&b':') {
            return None;
        }
        from += len + 2;
        if len == 0 && from != body.len() {
            return None;
        }
    }
    body.truncate(to);
    Some(())
}

/// Процентная запись по правилам AWS; `keep` остаётся разделителем. В строке
/// запроса (`plus`) `+` — пробел: так его читает и разбор правил.
fn recoded(text: &str, keep: char, plus: bool) -> Res<String> {
    let mut out: Vec<String> = Vec::new();
    for part in text.split(keep) {
        let mut raw = Vec::new();
        let mut bytes = part.bytes();
        while let Some(b) = bytes.next() {
            raw.push(match b {
                b'%' => {
                    let mut digit = || char::from(bytes.next()?).to_digit(16);
                    let code = digit().and_then(|h| Some(h * 16 + digit()?));
                    code.and_then(|c| u8::try_from(c).ok())
                        .ok_or("bad percent-encoding in the address")?
                }
                b'+' if plus => b' ',
                b => b,
            });
        }
        out.push(encoded_bytes(&raw));
    }
    Ok(out.join(&keep.to_string()))
}

/// Всё, кроме букв, цифр и `-_.~`, — процентами.
pub fn encoded(text: &str) -> String {
    encoded_bytes(text.as_bytes())
}

fn encoded_bytes(text: &[u8]) -> String {
    let mut out = String::new();
    for &b in text {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

pub fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::super::policy::AwsKey;
    use super::*;

    // Ключ, время и подписи — из примеров документации AWS.
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const AT: u64 = 1_369_353_600;

    fn creds() -> Creds {
        Creds {
            id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret: SECRET.into(),
            session: None,
        }
    }

    fn aws(region: &str, service: &str) -> Aws {
        Aws {
            name: "a".into(),
            key: AwsKey::Role(0),
            region: region.into(),
            service: service.into(),
        }
    }

    #[test]
    fn signatures_match_the_examples_of_aws() {
        let a = aws("us-east-1", "s3");
        for (path, sent, headers, names, signature) in [
            (
                "/test.txt",
                "/test.txt",
                &[("Range", "bytes=0-9")][..],
                "host;range;x-amz-content-sha256;x-amz-date",
                "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            ),
            (
                "/?lifecycle",
                "/?lifecycle=",
                &[],
                "host;x-amz-content-sha256;x-amz-date",
                "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
            ),
            (
                "/?prefix=J&max-keys=2",
                "/?max-keys=2&prefix=J",
                &[],
                "host;x-amz-content-sha256;x-amz-date",
                "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            ),
        ] {
            let host = "https://examplebucket.s3.amazonaws.com";
            let url = format!("{host}{path}");
            let (url, own) = sign(&a, &creds(), AT, "GET", &url, headers, None).unwrap();
            assert_eq!(url, format!("{host}{sent}"));
            assert_eq!(own[0].1, "20130524T000000Z");
            assert_eq!(
                own[2].1,
                format!(
                    "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders={names}, Signature={signature}"
                )
            );
        }
    }

    #[test]
    fn the_wrapping_of_the_sdk_is_taken_off() {
        let open = |text: &str| {
            let mut body = text.as_bytes().to_vec();
            unwrap(&mut body).map(|()| String::from_utf8(body).unwrap())
        };
        for (text, want) in [
            ("5\r\nhello\r\n0\r\n\r\n", "hello"),
            ("5\r\nhello\r\n1\r\n!\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n", "hello!"),
            ("A;chunk-signature=ab\r\n0123\r\n6789\r\n0;chunk-signature=cd\r\n\r\n", "0123\r\n6789"),
            ("0\r\n\r\n", ""),
            ("0\r\n", ""),
        ] {
            assert_eq!(open(text).as_deref(), Some(want), "{text:?}");
        }
        for bad in [
            "",
            "hello",
            "5\r\nhello",
            "5\r\nhello\r\n",
            "4\r\nhello\r\n0\r\n\r\n",
            "+5\r\nhello\r\n0\r\n\r\n",
            "\r\n\r\n",
            "fffffffff\r\n",
            "ffffffff\r\nx",
            "0\r\n\r\nmore",
            "0\r\nmore\r\n\r\n",
        ] {
            assert_eq!(open(bad), None, "{bad:?}");
        }
    }

    /// Не S3: путь закодирован дважды, тело и его тип подписаны. Подпись
    /// посчитана отдельной реализацией.
    #[test]
    fn other_services_encode_the_path_twice() {
        let (url, own) = sign(
            &aws("eu-west-1", "ses"),
            &creds(),
            AT,
            "POST",
            "https://email.eu-west-1.amazonaws.com/v2/a@b%3ac?b&a=1+2",
            &[("X-Note", " a  b ")],
            Some(("application/json", br#"{"a":1}"#)),
        )
        .unwrap();
        assert_eq!(
            url,
            "https://email.eu-west-1.amazonaws.com/v2/a%40b%3Ac?a=1%202&b="
        );
        assert!(
            own[2].1.ends_with(
                "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-note, Signature=b92d8cf23caf0576ac8e491b49450040ce46f7e3abf53252c514fa4de9d726d8"
            ),
            "{}",
            own[2].1
        );
        for bad in ["/%", "/%4", "/%zz", "/?a=%+1"] {
            let url = format!("https://a.test{bad}");
            assert!(sign(&aws("r", "s3"), &creds(), AT, "GET", &url, &[], None).is_err());
        }
    }
}
