//! Проверка входящего (`[verify.ИМЯ]` в правилах): подпись вебхука или данных
//! Telegram Mini Apps считается от ключа, который даёт и полный доступ к API.
//! Программа присылает пришедшее, а в ответ узнаёт только, верна ли подпись:
//! ни ключа, ни самой подписи она не получает и подделать ничего не может.

use super::hmac::{Clock, Form, Part, unhex};
use super::policy::Hash;
use super::rules;
use crate::https::Res;
use ring::{digest, hmac};
use std::time::Duration;
use wsos_manifest::keys::base64_decode;

/// Часы отправителя могут спешить на столько.
const AHEAD: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Verify {
    pub name: String,
    pub secret: String,
    pub scheme: Scheme,
    /// Старше — отказ: иначе перехваченное подошло бы и через год.
    pub max_age: Duration,
}

#[derive(Debug, Clone)]
pub enum Scheme {
    /// Подпись в заголовке запроса, `text` — из тела и времени.
    Header {
        key: Form,
        hash: Hash,
        text: Vec<Part>,
        output: Form,
        /// Имя заголовка и что стоит вокруг подписи.
        name: String,
        before: String,
        after: String,
        /// Заголовок со временем, если оно подписано.
        time: Option<(String, Clock)>,
    },
    /// `initData` мини-приложения Telegram: ключ — HMAC токена бота.
    TelegramMiniApp,
    /// Поля Telegram Login Widget: ключ — SHA-256 токена бота.
    TelegramLogin,
}

/// `Ok(None)` — подпись верна, `Ok(Some(…))` — почему нет; `Err` — беда с
/// секретом, а не с тем, что прислали.
pub fn check(
    v: &Verify,
    secret: &str,
    now: Duration,
    headers: &[(String, String)],
    body: &[u8],
) -> Res<Option<&'static str>> {
    let result = match &v.scheme {
        Scheme::Header {
            key,
            hash,
            text,
            output,
            name,
            before,
            after,
            time,
        } => {
            let hash = match hash {
                Hash::Sha256 => hmac::HMAC_SHA256,
                Hash::Sha512 => hmac::HMAC_SHA512,
            };
            let key = match key {
                Form::Text => Some(secret.as_bytes().to_vec()),
                Form::Base64 => base64_decode(secret),
                Form::Hex => unhex(secret),
            }
            .ok_or_else(|| {
                format!("secret {}: the key is not in the form named in key", v.secret)
            })?;
            let key = hmac::Key::new(hash, &key);
            (|| {
                let time = match time {
                    None => "",
                    Some((name, clock)) => {
                        let shown = only(headers, name)?;
                        let sent = shown.parse::<u64>().map_err(|_| "the time is not a number")?;
                        fresh(v, now, clock.read(sent))?;
                        shown
                    }
                };
                let tag = only(headers, name)?
                    .strip_prefix(before.as_str())
                    .and_then(|t| t.strip_suffix(after.as_str()))
                    .and_then(|t| match output {
                        Form::Base64 => base64_decode(t),
                        _ => unhex(t),
                    })
                    .ok_or("the signature is not in the form named in the rules")?;
                let mut signed = Vec::new();
                for part in text {
                    match part {
                        Part::Text(t) => signed.extend_from_slice(t.as_bytes()),
                        Part::Time => signed.extend_from_slice(time.as_bytes()),
                        // Другие части не пропускает разбор правил.
                        _ => signed.extend_from_slice(body),
                    }
                }
                matches(&key, &signed, &tag)
            })()
        }
        Scheme::TelegramMiniApp => {
            let salt = hmac::Key::new(hmac::HMAC_SHA256, b"WebAppData");
            telegram(v, hmac::sign(&salt, secret.as_bytes()).as_ref(), now, body)
        }
        Scheme::TelegramLogin => {
            let key = digest::digest(&digest::SHA256, secret.as_bytes());
            telegram(v, key.as_ref(), now, body)
        }
    };
    Ok(result.err())
}

fn matches(key: &hmac::Key, text: &[u8], tag: &[u8]) -> Result<(), &'static str> {
    hmac::verify(key, text, tag).map_err(|_| "the signature does not match")
}

fn fresh(v: &Verify, now: Duration, sent: Duration) -> Result<(), &'static str> {
    if sent > now + AHEAD {
        return Err("the time is in the future");
    }
    if now.saturating_sub(sent) > v.max_age {
        return Err("the time is older than max_age");
    }
    Ok(())
}

/// Значение заголовка. Повторённый — отказ: программа могла бы взять другой.
fn only<'a>(headers: &'a [(String, String)], name: &str) -> Result<&'a str, &'static str> {
    let mut all = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
    match (all.next(), all.next()) {
        (Some((_, v)), None) => Ok(v.trim()),
        (None, _) => Err("a header with the signature or the time is missing"),
        _ => Err("a header with the signature or the time is repeated"),
    }
}

/// Поля строки запроса: `hash` подписывает остальные, по алфавиту и по одному
/// на строке.
fn telegram(v: &Verify, key: &[u8], now: Duration, body: &[u8]) -> Result<(), &'static str> {
    const BAD: &str = "the body is not the string Telegram gave";
    let mut fields = rules::form(body.trim_ascii()).ok_or(BAD)?;
    fields.sort();
    // Перевод строки внутри поля и повтор имени дали бы ту же подпись другому
    // набору полей.
    let odd = |s: &str| s.contains(['\n', '\r']);
    if fields.iter().any(|(n, v)| odd(n) || odd(v) || n.contains('='))
        || fields.windows(2).any(|w| w[0].0 == w[1].0)
    {
        return Err(BAD);
    }
    let field = |name: &str| fields.iter().find(|(n, _)| n == name).map(|(_, v)| v);
    let tag = field("hash").and_then(|h| unhex(h)).ok_or(BAD)?;
    let sent = field("auth_date")
        .and_then(|t| t.parse().ok())
        .ok_or(BAD)?;
    let lines: Vec<String> = fields
        .iter()
        .filter(|(n, _)| n != "hash")
        .map(|(n, v)| format!("{n}={v}"))
        .collect();
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    matches(&key, lines.join("\n").as_bytes(), &tag)?;
    fresh(v, now, Duration::from_secs(sent))
}

#[cfg(test)]
mod tests {
    use super::super::policy::Policy;
    use super::*;

    // Подписи посчитаны Python, пример Slack — из его документации.
    const TOKEN: &str = "123456:TEST-token";
    const INIT: &str = "query_id=AAE1&user=%7B%22id%22%3A42%2C%22first_name%22%3A%22%D0%90%D0%BD%D0%BD%D0%B0+%5Cu0026+Co%22%7D&auth_date=1700000000&signature=abc-_&hash=4b3c9424ac26a2efae494074d0c6e21b5d2a42e27757650528f93ad976f56f32";
    const LOGIN: &str = "id=42&first_name=Anna&auth_date=1700000000&hash=0c776a37655aa460251f67f3fc55a9da3887b80a3b33e200ba70512667807100";
    const SENT: u64 = 1_700_000_000;

    fn rules(verify: &str) -> Result<Verify, String> {
        let text =
            format!("[app.a]\nlisten = 7001\nverify = [\"v\"]\n[verify.v]\nsecret = \"k\"\n{verify}\n");
        Policy::parse(&text).map(|mut p| p.verify.remove(0))
    }

    fn at(
        v: &Verify,
        secret: &str,
        now: u64,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Option<&'static str> {
        let headers: Vec<_> = headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        check(v, secret, Duration::from_secs(now), &headers, body.as_bytes()).unwrap()
    }

    #[test]
    fn telegram_strings_are_checked_with_a_key_made_from_the_token() {
        let app = rules("scheme = \"telegram-mini-app\"").unwrap();
        assert_eq!(at(&app, TOKEN, SENT + 5, &[], INIT), None);
        assert_eq!(at(&app, TOKEN, SENT - 30, &[], INIT), None);
        let wrong = Some("the signature does not match");
        assert_eq!(at(&app, "123456:other", SENT, &[], INIT), wrong);
        assert_eq!(at(&app, TOKEN, SENT, &[], &INIT.replace("42", "43")), wrong);
        // Токен верен, но схема другая.
        assert_eq!(at(&app, TOKEN, SENT, &[], LOGIN), wrong);
        let login = rules("scheme = \"telegram-login\"\nmax_age = \"1h\"").unwrap();
        assert_eq!(at(&login, TOKEN, SENT, &[], LOGIN), None);
        assert_eq!(at(&login, TOKEN, SENT, &[], INIT), wrong);

        let old = Some("the time is older than max_age");
        assert_eq!(at(&app, TOKEN, SENT + 86401, &[], INIT), old);
        assert_eq!(at(&login, TOKEN, SENT + 3601, &[], LOGIN), old);
        let future = Some("the time is in the future");
        assert_eq!(at(&app, TOKEN, SENT - 61, &[], INIT), future);
    }

    /// Та же подпись не подходит другому набору полей.
    #[test]
    fn telegram_fields_cannot_be_rearranged() {
        let v = rules("scheme = \"telegram-login\"").unwrap();
        let bad = Some("the body is not the string Telegram gave");
        assert!(LOGIN.starts_with("id=42&first_name=Anna&"));
        let glued = LOGIN.replace("id=42&first_name=Anna&", "first_name=Anna%0Aid%3D42&");
        assert_eq!(at(&v, TOKEN, SENT, &[], &glued), bad);
        for body in [
            format!("{LOGIN}&id=43"),
            LOGIN.replace("&hash=", "&h="),
            LOGIN.replace("&auth_date=", "&date="),
            "".into(),
            "{}".into(),
        ] {
            assert_eq!(at(&v, TOKEN, SENT, &[], &body), bad, "{body}");
        }
    }

    #[test]
    fn a_header_signature_covers_the_body_and_the_time() {
        let slack = rules(
            "text = \"v0:{time}:{body}\"\nheader = \"X-Slack-Signature: v0={}\"\ntime_header = \"X-Slack-Request-Timestamp\"",
        )
        .unwrap();
        let body = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
        let key = "8f742231b10e8888abcd99yyyzzz85a5";
        let sign = (
            "x-slack-signature",
            "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503",
        );
        let time = ("X-Slack-Request-Timestamp", "1531420618");
        let now = 1_531_420_618;
        assert_eq!(at(&slack, key, now, &[sign, time], body), None);
        let wrong = Some("the signature does not match");
        let later = ("X-Slack-Request-Timestamp", "1531420619");
        assert_eq!(at(&slack, key, now, &[sign, later], body), wrong);
        assert_eq!(at(&slack, key, now, &[sign, time], &body[1..]), wrong);
        assert_eq!(
            at(&slack, key, now + 301, &[sign, time], body),
            Some("the time is older than max_age")
        );
        assert_eq!(
            at(&slack, key, now, &[sign, time, time], body),
            Some("a header with the signature or the time is repeated")
        );
        for headers in [&[sign][..], &[time]] {
            assert_eq!(
                at(&slack, key, now, headers, body),
                Some("a header with the signature or the time is missing")
            );
        }
        let bare = ("X-Slack-Signature", &sign.1[3..]);
        assert_eq!(
            at(&slack, key, now, &[bare, time], body),
            Some("the signature is not in the form named in the rules")
        );

        let shop = rules("header = \"X-Shop: {}\"\noutput = \"base64\"").unwrap();
        let tag = ("X-Shop", "YqD1pswzpynWyJeRb1EN3WgAdomFDWuY9Wxg/X7ac6A=");
        assert_eq!(at(&shop, "app secret", now, &[tag], "{\"id\":1}"), None);
        assert_eq!(at(&shop, "app secret", now, &[tag], "{\"id\":2}"), wrong);
        let hex = rules("header = \"X-Shop: {}\"\nkey = \"hex\"").unwrap();
        assert!(check(&hex, "not hex", Duration::ZERO, &[], b"").is_err());
    }

    #[test]
    fn mistakes_in_the_rules_are_told() {
        for (text, want) in [
            ("scheme = \"discord\"", "scheme is telegram-mini-app or"),
            ("scheme = \"telegram-login\"\nhash = \"sha512\"", "unknown key hash"),
            ("", "needs header"),
            ("header = \"X-S: v0=\"", "header is NAME: VALUE"),
            ("header = \"X-S: {}{}\"", "header is NAME: VALUE"),
            ("header = \"X-S: {}\"\ntext = \"{time}\"", "text has {body}"),
            ("header = \"X-S: {}\"\ntext = \"{k}{body}\"", "text has {body}"),
            ("header = \"X-S: {}\"\ntext = \"{time}{body}\"", "time_header names"),
            ("header = \"X-S: {}\"\ntime_header = \"X-T\"", "time_header names"),
            ("header = \"X-S: {}\"\nmax_age = \"5m\"", "max_age needs time_header"),
            ("header = \"X-S: {}\"\nhash = \"md5\"", "hash is sha256 or sha512"),
        ] {
            let e = rules(text).unwrap_err();
            assert!(e.contains(want), "{text}: {e}");
        }
        let parse = |text: &str| Policy::parse(text).unwrap_err();
        let v = "[verify.v]\nsecret = \"k\"\nscheme = \"telegram-login\"\n";
        let e = parse("[app.a]\nlisten = 1\nverify = [\"w\"]\n");
        assert!(e.contains("no [verify.w]"), "{e}");
        let c = "[app.a]\nlisten = 1\nchannels = [\"NAME\"]\n[channel.NAME]\nto = \"https://a.test\"\noverflow = \"merge\"\n";
        let e = parse(&format!("{v}{}", c.replace("NAME", "x")));
        assert!(e.contains("verify v: no app names it"), "{e}");
        let e = parse(&format!("{v}{}", c.replace("NAME", "verify")));
        assert!(e.contains("the name is taken"), "{e}");
    }
}
