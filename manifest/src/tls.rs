//! Пакет TLS для терминатора: сертификат с цепочкой и закрытый ключ в PEM.
//! Ядро принимает его с консоли (`tls set`, сертификат продлён или ключ
//! украден) и проверяет до того, как отдать терминатору: блоки PEM,
//! один закрытый ключ, срок первого сертификата. Совпадение ключа с
//! сертификатом проверяет терминатор (rustls, Bun): если он с новым пакетом
//! не поднялся или в рукопожатии отдаёт не тот сертификат ([`probe`]),
//! ядро возвращает прежний.
//!
//! Из сертификата читается то, что нужно владельцу на консоли: имена
//! (`subjectAltName`, иначе CN) и срок. Подпись цепочки не проверяется: её
//! проверяют клиенты.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Наибольший размер пакета (цепочка из нескольких сертификатов и ключ).
pub const MAX_BUNDLE: usize = 64 * 1024;

/// Блок PEM: метка и данные.
pub struct Block {
    pub label: String,
    pub der: Vec<u8>,
}

/// Блоки PEM текста по порядку. Текст между блоками пропускается.
pub fn pem_blocks(text: &str) -> Result<Vec<Block>, &'static str> {
    let mut out = Vec::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let end = alloc::format!("-----END {label}-----");
        let mut body = String::new();
        loop {
            match lines.next() {
                Some(l) if l == end => break,
                Some(l) => body.push_str(l),
                None => return Err("PEM: no END line"),
            }
        }
        let der = crate::keys::base64_decode(&body).ok_or("PEM: bad base64")?;
        out.push(Block {
            label: label.to_string(),
            der,
        });
    }
    Ok(out)
}

/// Проверенный пакет: PEM цепочки, PEM ключа и сведения о первом
/// сертификате.
pub struct Bundle {
    pub cert_pem: String,
    pub key_pem: String,
    pub info: CertInfo,
    /// Открытый ключ сертификата сверен с закрытым. `false` — в закрытом
    /// открытого нет, и пару проверит только терминатор.
    pub key_checked: bool,
}

/// Без ключа: пакет может попасть в лог или сообщение об ошибке.
impl core::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bundle")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

/// Что видно из сертификата.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// Начало и конец срока, секунды Unix.
    pub not_before: i64,
    pub not_after: i64,
    /// Имена DNS из `subjectAltName`, иначе CN.
    pub names: Vec<String>,
    /// Выдан сам себе: издатель — тот же, что владелец.
    pub self_issued: bool,
}

/// Срок сертификата от УЦ, больше которого не бывает: у публичных — 398 дней,
/// у своих с ACME — обычно меньше.
pub const ACME_MAX_LIFE_S: i64 = 400 * 86_400;

/// Допуск расхождения часов, с: сертификат, выпущенный «только что» по
/// часам удостоверяющего центра, принимается, даже если часы машины
/// немного отстают.
pub const CLOCK_SKEW_S: i64 = 300;

impl CertInfo {
    /// Действует ли сертификат в момент `now` (секунды Unix):
    /// `not_before ≤ now < not_after`, с допуском [`CLOCK_SKEW_S`] на начало.
    pub fn valid_at(&self, now: i64) -> bool {
        self.not_before <= now.saturating_add(CLOCK_SKEW_S) && now < self.not_after
    }

    /// Чем сертификат не похож на выпущенный УЦ по ACME; `None` — похож.
    ///
    /// Подпись ядро не проверяет: захваченный клиент ACME может назвать любого
    /// издателя. Но сертификат на десять лет от него закрыл бы сайт надолго —
    /// продлевать его никто бы не стал.
    pub fn not_from_acme(&self) -> Option<&'static str> {
        if self.self_issued {
            Some("the certificate is self-signed, not from a CA")
        } else if self.not_after.saturating_sub(self.not_before) > ACME_MAX_LIFE_S {
            Some("the certificate is valid for more than 400 days: a CA does not issue such over ACME")
        } else {
            None
        }
    }
}

/// Разбирает пакет: сертификаты (первый — сервера) и ровно один закрытый
/// ключ. `now` — секунды Unix: истёкший или ещё не действующий сертификат
/// не принимается; `i64::MIN` — без проверки срока (выбор при загрузке
/// делает вызывающий, см. [`CertInfo::valid_at`]).
pub fn bundle(text: &str, now: i64) -> Result<Bundle, &'static str> {
    if text.len() > MAX_BUNDLE {
        return Err("bundle: over 64 KiB");
    }
    let blocks = pem_blocks(text)?;
    let certs: Vec<&Block> = blocks.iter().filter(|b| b.label == "CERTIFICATE").collect();
    let keys: Vec<&Block> = blocks
        .iter()
        .filter(|b| b.label.ends_with("PRIVATE KEY"))
        .collect();
    if certs.is_empty() {
        return Err("bundle: no CERTIFICATE block");
    }
    if keys.len() != 1 {
        return Err("bundle: exactly one PRIVATE KEY block is needed");
    }
    if blocks.iter().any(|b| b.label.contains("ENCRYPTED")) {
        return Err("bundle: the key is encrypted: the terminator needs it without a passphrase");
    }
    let info = cert_info(&certs[0].der).ok_or("bundle: the first certificate does not parse")?;
    if info.not_after <= now {
        return Err("bundle: the certificate has expired");
    }
    if now != i64::MIN && info.not_before > now.saturating_add(CLOCK_SKEW_S) {
        return Err(
            "bundle: the certificate is not valid yet (check the clock or the certificate)",
        );
    }
    let key_checked = match key_matches(&certs[0].der, keys[0]) {
        Some(false) => return Err("bundle: the private key does not belong to the certificate"),
        known => known.is_some(),
    };
    let pem = |b: &Block| {
        let body = crate::keys::base64_encode(&b.der, true);
        let mut s = alloc::format!("-----BEGIN {}-----\n", b.label);
        for chunk in body.as_bytes().chunks(64) {
            s.push_str(core::str::from_utf8(chunk).unwrap_or(""));
            s.push('\n');
        }
        s.push_str(&alloc::format!("-----END {}-----\n", b.label));
        s
    };
    Ok(Bundle {
        cert_pem: certs.iter().map(|b| pem(b)).collect(),
        key_pem: pem(keys[0]),
        info,
        key_checked,
    })
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Открытый ключ: алгоритм и значение. У RSA значение — модуль, у остальных —
/// точка.
type PublicKey<'a> = (&'a [u8], &'a [u8]);

/// Тот ли открытый ключ в закрытом, что и в сертификате; `None` — открытого в
/// закрытом нет или вид ключа незнаком.
///
/// Терминатор чужой ключ тоже отвергнет, но если других сертификатов нет, он
/// оставит прежние настройки — и при обновлении ключа к тому же сертификату
/// проба рукопожатием увидела бы ожидаемый сертификат, а HTTPS пропал бы при
/// следующем запуске (аудит 2026-12-20).
fn key_matches(cert: &[u8], key: &Block) -> Option<bool> {
    let (cert_alg, cert_key) = cert_public(cert)?;
    let (alg, public) = match key.label.as_str() {
        "PRIVATE KEY" => pkcs8_public(&key.der)?,
        "EC PRIVATE KEY" => (OID_EC, Some(ec_public(&key.der)?)),
        "RSA PRIVATE KEY" => (OID_RSA, Some(rsa_modulus(&key.der)?)),
        _ => return None,
    };
    if cert_alg != alg {
        return Some(false);
    }
    let public = public?;
    // Сжатая точка рядом с полной — один ключ в двух записях: не сравнить.
    (alg == OID_RSA || public.len() == cert_key.len()).then(|| public == cert_key)
}

/// `subjectPublicKeyInfo` сертификата.
fn cert_public(der: &[u8]) -> Option<PublicKey<'_>> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, mut rest, _) = tlv(cert)? else {
        return None;
    };
    if let (0xa0, _, r) = tlv(rest)? {
        rest = r;
    }
    // Номер, подпись, издатель, срок, субъект.
    for _ in 0..5 {
        (_, _, rest) = tlv(rest)?;
    }
    let (0x30, spki, _) = tlv(rest)? else {
        return None;
    };
    let (0x30, alg, r) = tlv(spki)? else {
        return None;
    };
    let (0x06, oid, _) = tlv(alg)? else {
        return None;
    };
    let (0x03, bits, _) = tlv(r)? else {
        return None;
    };
    let key = bits.strip_prefix(&[0])?;
    if oid != OID_RSA {
        return Some((oid, key));
    }
    let (0x30, rsa, _) = tlv(key)? else {
        return None;
    };
    let (0x02, modulus, _) = tlv(rsa)? else {
        return None;
    };
    Some((oid, modulus))
}

/// PKCS#8 (RFC 5958): алгоритм и открытый ключ, если он внутри есть.
fn pkcs8_public(der: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let (0x30, info, _) = tlv(der)? else {
        return None;
    };
    let (0x02, _version, r) = tlv(info)? else {
        return None;
    };
    let (0x30, alg, r) = tlv(r)? else {
        return None;
    };
    let (0x06, oid, _) = tlv(alg)? else {
        return None;
    };
    let (0x04, key, mut r) = tlv(r)? else {
        return None;
    };
    let mut public = match oid {
        OID_EC => ec_public(key),
        OID_RSA => rsa_modulus(key),
        _ => None,
    };
    while let Some((tag, bits, next)) = tlv(r) {
        if tag == 0x81 {
            public = public.or(bits.strip_prefix(&[0]));
        }
        r = next;
    }
    Some((oid, public))
}

/// Точка из `ECPrivateKey` (RFC 5915): поле необязательное.
fn ec_public(der: &[u8]) -> Option<&[u8]> {
    let (0x30, mut r, _) = tlv(der)? else {
        return None;
    };
    while let Some((tag, value, next)) = tlv(r) {
        if tag == 0xa1 {
            let (0x03, bits, _) = tlv(value)? else {
                return None;
            };
            return bits.strip_prefix(&[0]);
        }
        r = next;
    }
    None
}

/// Модуль из `RSAPrivateKey` (RFC 8017, A.1.2).
fn rsa_modulus(der: &[u8]) -> Option<&[u8]> {
    let (0x30, key, _) = tlv(der)? else {
        return None;
    };
    let (0x02, _version, r) = tlv(key)? else {
        return None;
    };
    let (0x02, modulus, _) = tlv(r)? else {
        return None;
    };
    Some(modulus)
}

/// Элемент DER: тег, содержимое и остаток.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (
            rest[..n]
                .iter()
                .fold(0usize, |a, &x| (a << 8) | usize::from(x)),
            &rest[n..],
        )
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// Срок и имена из сертификата X.509 (DER).
pub fn cert_info(der: &[u8]) -> Option<CertInfo> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut rest = tbs;
    // [0] версия — необязательна.
    let (tag, _, r) = tlv(rest)?;
    if tag == 0xa0 {
        rest = r;
    }
    let (_serial, _, r) = tlv(rest)?;
    let (_sig_alg, _, r) = tlv(r)?;
    let (_, issuer, r) = tlv(r)?;
    let (0x30, validity, r) = tlv(r)? else {
        return None;
    };
    let (t1, v1, vr) = tlv(validity)?;
    let (t2, v2, _) = tlv(vr)?;
    let not_before = time(t1, v1)?;
    let not_after = time(t2, v2)?;
    let (0x30, subject, r) = tlv(r)? else {
        return None;
    };
    let (_spki, _, mut r) = tlv(r)?;
    // Расширения — [3] в конце tbs (до них могут быть [1], [2]).
    let mut names = Vec::new();
    while let Some((tag, content, next)) = tlv(r) {
        if tag == 0xa3 {
            names = san(content).unwrap_or_default();
        }
        r = next;
    }
    if names.is_empty()
        && let Some(cn) = common_name(subject)
    {
        names.push(cn);
    }
    Some(CertInfo {
        not_before,
        not_after,
        names,
        self_issued: issuer == subject,
    })
}

/// Имена DNS из расширения subjectAltName (2.5.29.17).
fn san(ext: &[u8]) -> Option<Vec<String>> {
    let (0x30, mut list, _) = tlv(ext)? else {
        return None;
    };
    while let Some((0x30, e, next)) = tlv(list) {
        list = next;
        let (0x06, oid, r) = tlv(e)? else { continue };
        if oid != [0x55, 0x1d, 0x11] {
            continue;
        }
        // Необязательный BOOLEAN critical, затем OCTET STRING.
        let (mut tag, mut value, r2) = tlv(r)?;
        if tag == 0x01 {
            (tag, value, _) = tlv(r2)?;
        }
        if tag != 0x04 {
            return None;
        }
        let (0x30, mut gn, _) = tlv(value)? else {
            return None;
        };
        let mut names = Vec::new();
        while let Some((tag, v, next)) = tlv(gn) {
            if tag == 0x82 {
                names.push(String::from_utf8_lossy(v).into_owned());
            }
            gn = next;
        }
        return Some(names);
    }
    None
}

/// CN (2.5.4.3) имени субъекта.
fn common_name(name: &[u8]) -> Option<String> {
    let mut rdns = name;
    while let Some((0x31, set, next)) = tlv(rdns) {
        rdns = next;
        let (0x30, atv, _) = tlv(set)? else { continue };
        let (0x06, oid, r) = tlv(atv)? else { continue };
        if oid == [0x55, 0x04, 0x03] {
            let (_, v, _) = tlv(r)?;
            return Some(String::from_utf8_lossy(v).into_owned());
        }
    }
    None
}

/// UTCTime (0x17, YYMMDDHHMMSSZ) или GeneralizedTime (0x18,
/// YYYYMMDDHHMMSSZ) — секунды Unix.
fn time(tag: u8, v: &[u8]) -> Option<i64> {
    let s = core::str::from_utf8(v).ok()?.strip_suffix('Z')?;
    // Только цифры: срезы ниже — по байтам (не-ASCII в DER — паника на
    // границе символа), а `parse` принял бы и знак.
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, s) = match tag {
        0x17 if s.len() == 12 => {
            let y: i64 = s[..2].parse().ok()?;
            (if y < 50 { 2000 + y } else { 1900 + y }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| s.get(i..i + 2)?.parse::<i64>().ok();
    let (mon, day, h, m, sec) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    if !(1..=12).contains(&mon) || !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some(days_from_civil(year, mon, day) * 86_400 + h * 3600 + m * 60 + sec)
}

/// Дни от 1970-01-01 (алгоритм Хиннанта).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Год, месяц и день из дней от 1970-01-01 (обратное [`days_from_civil`]).
pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Дата `YYYY-MM-DD` из секунд Unix.
pub fn date(unix: i64) -> String {
    let (y, m, d) = civil_from_days(unix.div_euclid(86_400));
    alloc::format!("{y:04}-{m:02}-{d:02}")
}

/// Проверка терминатора рукопожатием TLS 1.2 (`kernel/src/tls.rs`, после
/// смены сертификата): ядро шлёт [`probe_client_hello`] и читает ответ
/// [`probe_response`] до сертификата сервера. В TLS 1.2 сообщение
/// Certificate идёт открытым текстом, поэтому сертификат, который терминатор
/// на самом деле отдаёт клиентам, виден без криптографии в ядре; дальше
/// рукопожатие не продолжается. Владение ключом здесь не проверяется: это
/// делает терминатор при запуске (ключ не от сертификата — выход с кодом 2).
///
/// В TLS 1.3 сертификат зашифрован. Если в терминаторе выключат TLS 1.2,
/// ответом будет alert `protocol_version` ([`ALERT_PROTOCOL_VERSION`]):
/// проверка тогда только «отвечает на рукопожатие».
pub mod probe {
    use alloc::vec::Vec;

    /// Alert `protocol_version` (RFC 5246, 7.2): TLS 1.2 у сервера выключен.
    pub const ALERT_PROTOCOL_VERSION: u8 = 70;
    /// Наибольший ответ, который стоит читать до сертификата: цепочка из
    /// нескольких сертификатов умещается.
    pub const MAX_RESPONSE: usize = 64 * 1024;

    /// Наборы шифров ECDHE (AEAD) TLS 1.2, которые есть у rustls.
    const SUITES: [u16; 6] = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8];
    /// x25519, secp256r1, secp384r1.
    const GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018];
    /// ECDSA P-256/P-384/P-521, RSA-PSS, RSA PKCS#1, Ed25519.
    const SIG_ALGS: [u16; 10] = [
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807,
    ];

    fn u16s(out: &mut Vec<u8>, v: &[u16]) {
        for x in v {
            out.extend_from_slice(&x.to_be_bytes());
        }
    }

    fn ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }

    /// ClientHello только TLS 1.2 (без `supported_versions`), в одной записи.
    /// `server_name` — SNI (имя без `*`), если есть.
    pub fn probe_client_hello(random: &[u8; 32], server_name: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(name) =
            server_name.filter(|n| !n.is_empty() && !n.contains('*') && n.len() < 256)
        {
            let mut d = Vec::new();
            d.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            d.push(0); // host_name
            d.extend_from_slice(&(name.len() as u16).to_be_bytes());
            d.extend_from_slice(name.as_bytes());
            ext(&mut exts, 0x0000, &d);
        }
        let mut groups = Vec::new();
        groups.extend_from_slice(&((GROUPS.len() * 2) as u16).to_be_bytes());
        u16s(&mut groups, &GROUPS);
        ext(&mut exts, 0x000a, &groups);
        ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats: uncompressed
        let mut sigs = Vec::new();
        sigs.extend_from_slice(&((SIG_ALGS.len() * 2) as u16).to_be_bytes());
        u16s(&mut sigs, &SIG_ALGS);
        ext(&mut exts, 0x000d, &sigs);
        ext(&mut exts, 0x0017, &[]); // extended_master_secret
        ext(&mut exts, 0xff01, &[0]); // renegotiation_info: пустой

        let mut body = Vec::new();
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(random);
        body.push(0); // session_id
        body.extend_from_slice(&((SUITES.len() * 2) as u16).to_be_bytes());
        u16s(&mut body, &SUITES);
        body.extend_from_slice(&[1, 0]); // compression: null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(body.len() + 4);
        hs.push(1); // client_hello
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(hs.len() + 5);
        rec.extend_from_slice(&[22, 3, 1]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// Итог чтения ответа.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Answer {
        /// ServerHello TLS 1.2 и затем Certificate: первый сертификат (DER).
        Certificate(Vec<u8>),
        /// Сервер ответил alert (код описания).
        Alert(u8),
    }

    fn u24(b: &[u8]) -> usize {
        (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
    }

    /// Разбирает накопленный ответ сервера с начала. `Ok(None)` — нужно
    /// больше байтов; `Err` — ответ не похож на рукопожатие TLS 1.2.
    pub fn probe_response(data: &[u8]) -> Result<Option<Answer>, &'static str> {
        let mut hs = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            if rest.len() < 5 {
                break;
            }
            let (kind, major, len) = (
                rest[0],
                rest[1],
                usize::from(u16::from_be_bytes([rest[3], rest[4]])),
            );
            if major != 3 || len > 16_384 + 2048 {
                return Err("not a TLS record");
            }
            let Some(payload) = rest.get(5..5 + len) else {
                break;
            };
            match kind {
                21 if len >= 2 => return Ok(Some(Answer::Alert(payload[1]))),
                22 => hs.extend_from_slice(payload),
                _ => return Err("unexpected TLS record before the certificate"),
            }
            rest = &rest[5 + len..];
        }
        let mut msgs = hs.as_slice();
        let mut seen_hello = false;
        while msgs.len() >= 4 {
            let (kind, len) = (msgs[0], u24(&msgs[1..4]));
            let Some(body) = msgs.get(4..4 + len) else {
                break;
            };
            match kind {
                2 => {
                    if body.get(..2) != Some(&[3, 3]) {
                        return Err("the server did not choose TLS 1.2");
                    }
                    seen_hello = true;
                }
                11 if seen_hello => {
                    if body.len() < 6 {
                        return Err("empty Certificate message");
                    }
                    let first = u24(&body[3..6]);
                    let der = body.get(6..6 + first).ok_or("bad Certificate message")?;
                    if first == 0 {
                        return Err("empty Certificate message");
                    }
                    return Ok(Some(Answer::Certificate(der.to_vec())));
                }
                _ => return Err("unexpected handshake message before the certificate"),
            }
            msgs = &msgs[4 + len..];
        }
        if data.len() > MAX_RESPONSE {
            return Err("no certificate in the first 64 KiB");
        }
        Ok(None)
    }
}

/// Покрывает ли имя сертификата `cert` имя сервера `name` (`server_name`):
/// точное совпадение (без учёта регистра) или `*.суффикс` сертификата на
/// одну метку (RFC 6125). Маска сервера (`*.example.com`) покрывается
/// только такой же маской сертификата.
pub fn covers(cert: &str, name: &str) -> bool {
    if cert.eq_ignore_ascii_case(name) {
        return true;
    }
    match (cert.strip_prefix("*."), name.split_once('.')) {
        (Some(suffix), Some((label, rest))) => {
            label != "*" && !label.is_empty() && rest.eq_ignore_ascii_case(suffix)
        }
        _ => false,
    }
}

/// Набор сертификатов терминатора (этап 14): файл `/run/wsos/tls`, его
/// пишет ядро, читает терминатор при запуске и по `SIGHUP`.
///
/// ```text
/// server shop
/// default
/// name shop.test
/// name *.shop.test
/// -----BEGIN CERTIFICATE-----
/// …
/// -----END PRIVATE KEY-----
/// end
/// ```
///
/// Запись выбирается по SNI ([`pick`]): точное имя, затем самая длинная
/// маска `*.суффикс` (любой глубины, как `server_name` у nginx), затем
/// запись `default`.
pub mod set {
    use crate::files::Last;
    use crate::server::{Action, Name, Names};
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Entry {
        /// Имя сервера манифеста; пусто — общий сертификат.
        pub server: String,
        pub default: bool,
        /// Имена сервера (`server_name`), строчными.
        pub names: Vec<String>,
        pub cert_pem: String,
        pub key_pem: String,
    }

    /// Какой программе принадлежит имя: терминатор делит между ними места.
    /// Строки `# site ИМЯ НОМЕР` — для прежних версий это комментарии. Номер
    /// общий у серверов одной программы; сервер без программы — сам по себе.
    pub fn sites(m: &crate::Manifest) -> String {
        let mut s = String::new();
        for (i, server) in m.servers.iter().enumerate() {
            let site = match &server.directives.action {
                Some(Action::Proxy(p)) => *p,
                Some(Action::Files(f)) => match f.last {
                    Last::Program(p) => p,
                    _ => m.programs.len() + i,
                },
                _ => m.programs.len() + i,
            };
            let names = server.names.iter().map(Name::to_string);
            for name in names.chain(server.default.then(|| "-".to_string())) {
                s.push_str(&alloc::format!("# site {name} {site}\n"));
            }
        }
        s.push_str(&access(m));
        s
    }

    /// SHA-256 из 64 шестнадцатеричных цифр.
    pub fn key_sum(text: &str) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        if text.len() != 64 {
            return None;
        }
        for (b, d) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let v = |c: u8| char::from(c).to_digit(16);
            *b = (v(d[0])? << 4 | v(d[1])?) as u8;
        }
        Some(out)
    }

    /// Кому открыты сайты (`ssl_client_keys`): строки `# access ИМЯ КЛЮЧ,КЛЮЧ`,
    /// у открытых — `-`. Имена — всех серверов, чтобы по SNI выбирался тот же
    /// сервер, что у входной точки. Закрытых нет — пусто.
    pub fn access(m: &crate::Manifest) -> String {
        let mut s = String::new();
        if m.servers.iter().all(|v| v.client_keys.is_empty()) {
            return s;
        }
        for server in &m.servers {
            let mut keys = String::new();
            for key in &server.client_keys {
                if !keys.is_empty() {
                    keys.push(',');
                }
                for b in key {
                    keys.push_str(&alloc::format!("{b:02x}"));
                }
            }
            if keys.is_empty() {
                keys.push('-');
            }
            let names = server.names.iter().map(Name::to_string);
            for name in names.chain(server.default.then(|| "-".to_string())) {
                s.push_str(&alloc::format!("# access {name} {keys}\n"));
            }
        }
        s
    }

    /// Разбор [`access`]: имена и списки ключей; пустой список — открыт всем.
    /// Испорченный ключ никому не подходит, но сайт не открывает.
    pub fn parse_access(text: &str) -> (Names, Vec<Vec<[u8; 32]>>) {
        let (mut names, mut default, mut lists) = (Vec::new(), None, Vec::new());
        for line in text.lines().filter_map(|l| l.strip_prefix("# access ")) {
            let Some((name, keys)) = line.trim_end().split_once(' ') else { continue };
            match name {
                "-" => default = Some(lists.len()),
                _ => names.push((name.to_ascii_lowercase(), lists.len())),
            }
            lists.push(match keys {
                "-" => Vec::new(),
                _ => keys.split(',').map(|k| key_sum(k).unwrap_or_default()).collect(),
            });
        }
        (Names::new(names.into_iter(), default), lists)
    }

    /// Разбор [`sites`]: имена с номерами и сколько всего номеров.
    pub fn parse_sites(text: &str) -> (Names, usize) {
        let mut names = Vec::new();
        let mut default = None;
        let mut all = Vec::new();
        for line in text.lines().filter_map(|l| l.strip_prefix("# site ")) {
            let Some((name, site)) = line.trim_end().split_once(' ') else { continue };
            let Ok(site) = site.parse::<usize>() else { continue };
            all.push(site);
            match name {
                "-" => default = Some(site),
                _ => names.push((name.to_ascii_lowercase(), site)),
            }
        }
        all.sort_unstable();
        all.dedup();
        (Names::new(names.into_iter(), default), all.len())
    }

    pub fn render(entries: &[Entry]) -> String {
        render_with("", entries)
    }

    /// Набор со строками [`sites`] в начале.
    pub fn render_with(sites: &str, entries: &[Entry]) -> String {
        const HEAD: &str = "# WS-OS: TLS certificates by server (kernel, /run/wsos/tls)\n";
        // Сразу нужного размера: строка, выросшая по дороге, оставила бы в
        // куче прежние буферы с ключами.
        let size = |e: &Entry| {
            let names: usize = e.names.iter().map(|n| n.len() + 6).sum();
            e.server.len() + names + e.cert_pem.len() + e.key_pem.len() + 32
        };
        let mut s = String::with_capacity(HEAD.len() + sites.len() + entries.iter().map(size).sum::<usize>());
        s.push_str(HEAD);
        s.push_str(sites);
        for e in entries {
            s.push_str("server ");
            s.push_str(if e.server.is_empty() { "-" } else { &e.server });
            s.push('\n');
            if e.default {
                s.push_str("default\n");
            }
            for n in &e.names {
                s.push_str("name ");
                s.push_str(n);
                s.push('\n');
            }
            s.push_str(&e.cert_pem);
            s.push_str(&e.key_pem);
            s.push_str("end\n");
        }
        s
    }

    pub fn parse(text: &str) -> Result<Vec<Entry>, &'static str> {
        let mut out = Vec::new();
        let mut cur: Option<(Entry, String)> = None;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if let Some((e, pem)) = &mut cur {
                if line == "end" {
                    let (mut e, pem) = cur.take().expect("open entry");
                    let blocks = super::pem_blocks(&pem)?;
                    if !blocks.iter().any(|b| b.label == "CERTIFICATE")
                        || blocks
                            .iter()
                            .filter(|b| b.label.ends_with("PRIVATE KEY"))
                            .count()
                            != 1
                    {
                        return Err("tls set: an entry needs certificates and one key");
                    }
                    // PEM — как есть, по блокам: сертификаты, затем ключ.
                    let (mut certs, mut key) = (String::new(), String::new());
                    let mut into_key = false;
                    for l in pem.lines() {
                        if l.starts_with("-----BEGIN ") {
                            into_key = l.contains("PRIVATE KEY");
                        }
                        let dst = if into_key { &mut key } else { &mut certs };
                        dst.push_str(l);
                        dst.push('\n');
                    }
                    e.cert_pem = certs;
                    e.key_pem = key;
                    out.push(e);
                } else if line == "default" && pem.is_empty() {
                    e.default = true;
                } else if let Some(n) = line.strip_prefix("name ").filter(|_| pem.is_empty()) {
                    e.names.push(n.trim().to_ascii_lowercase());
                } else {
                    pem.push_str(line);
                    pem.push('\n');
                }
            } else if let Some(name) = line.strip_prefix("server ") {
                let name = name.trim();
                let server = if name == "-" {
                    String::new()
                } else {
                    name.to_string()
                };
                let e = Entry {
                    server,
                    default: false,
                    names: Vec::new(),
                    cert_pem: String::new(),
                    key_pem: String::new(),
                };
                cur = Some((e, String::new()));
            } else if !(line.is_empty() || line.starts_with('#')) {
                return Err("tls set: expected \"server NAME\"");
            }
        }
        if cur.is_some() {
            return Err("tls set: no \"end\" after an entry");
        }
        Ok(out)
    }

    /// Имена записей для выбора по SNI ([`pick`]).
    pub fn names(entries: &[Entry]) -> Names {
        let names = entries
            .iter()
            .enumerate()
            .flat_map(|(i, e)| e.names.iter().map(move |n| (n.clone(), i)));
        Names::new(names, entries.iter().position(|e| e.default))
    }

    /// Запись для имени из SNI (`None` — клиент его не прислал).
    pub fn pick(names: &Names, sni: Option<&str>) -> Option<usize> {
        let host = sni.map(|s| s.trim_end_matches('.').to_ascii_lowercase());
        names.find(host.as_deref())
    }
}

/// Ключи билетов сессий TLS. Держит их ядро, только в памяти:
/// терминатор, который перезапустился, открывает билеты, выданные до того.
/// Текущим ключом билеты шифруются [`ROTATE_S`], ещё столько же он их только
/// открывает, затем стирается: украденный ключ открывает записанный трафик
/// не больше чем за это время (и только TLS 1.2: в TLS 1.3 возобновление —
/// с новым обменом ключами).
pub mod tickets {
    use alloc::string::String;
    use alloc::vec::Vec;

    /// Имя ключа в начале билета.
    pub const NAME: usize = 16;
    /// Имя и ключ ChaCha20-Poly1305.
    pub const KEY: usize = NAME + 32;
    pub const ROTATE_S: u64 = 6 * 3600;

    /// Текущий ключ и прежний.
    #[derive(Debug, Default)]
    pub struct Keys {
        keys: Vec<[u8; KEY]>,
        born_s: u64,
    }

    impl Keys {
        pub const fn new() -> Keys {
            Keys {
                keys: Vec::new(),
                born_s: 0,
            }
        }

        /// Нужен новый ключ — вызывающий даёт его в [`Keys::text`].
        pub fn due(&self, now_s: u64) -> bool {
            self.keys.is_empty() || now_s.saturating_sub(self.born_s) >= ROTATE_S
        }

        /// Файл для терминатора. `fresh` — случайный ключ на случай смены;
        /// без него просроченный ключ остаётся, пока не выйдет и второй срок.
        pub fn text(&mut self, now_s: u64, fresh: Option<[u8; KEY]>) -> String {
            let age = now_s.saturating_sub(self.born_s);
            if age >= 2 * ROTATE_S {
                self.forget();
            }
            if let (true, Some(new)) = (self.due(now_s), fresh) {
                if let Some(old) = self.keys.get_mut(1) {
                    wipe(old);
                }
                self.keys.truncate(1);
                // Вектор не растёт: прежний буфер с ключом не освобождается
                // без стирания.
                self.keys.reserve_exact(2 - self.keys.len());
                self.keys.insert(0, new);
                self.born_s = now_s;
            }
            render(&self.keys)
        }

        /// Все билеты перестают открываться (ключ сервера заменён вручную).
        pub fn forget(&mut self) {
            self.keys.iter_mut().for_each(wipe);
            self.keys.clear();
        }
    }

    fn wipe(key: &mut [u8; KEY]) {
        key.fill(0);
        core::hint::black_box(key);
    }

    /// Ключ на строку, текущий — первым.
    pub fn render(keys: &[[u8; KEY]]) -> String {
        let digit = |d: u8| char::from_digit(u32::from(d), 16).unwrap_or('0');
        let mut s = String::with_capacity(keys.len() * (2 * KEY + 1));
        for k in keys {
            for b in k {
                s.push(digit(b >> 4));
                s.push(digit(b & 15));
            }
            s.push('\n');
        }
        s
    }

    /// Ключи из файла; с испорченной строкой — ни одного.
    pub fn parse(text: &str) -> Vec<[u8; KEY]> {
        let key = |line: &str| -> Option<[u8; KEY]> {
            let digits = line.as_bytes();
            if digits.len() != 2 * KEY {
                return None;
            }
            let mut out = [0u8; KEY];
            for (b, d) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
                let v = |c: u8| char::from(c).to_digit(16);
                *b = (v(d[0])? << 4 | v(d[1])?) as u8;
            }
            Some(out)
        };
        text.lines()
            .map(key)
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default()
    }
}
