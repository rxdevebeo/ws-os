//! Запечатывание в TPM 2.0 под значения PCR.
//!
//! [`seal`] отдаёт TPM короткий секрет и политику — отпечаток значений PCR
//! ([`policy`]); возвращает закрытый блок, который открывает только тот же TPM
//! и только при этих значениях ([`unseal`]). Политика считается заранее,
//! поэтому запечатать можно и под ядро, которое ещё не запускали.
//!
//! По шине секрет не идёт открыто: он передаётся в сессии, ключ которой —
//! от соли, зашифрованной ключом хранения TPM (ECDH на P-256). Это закрывает
//! от прослушивания шины. От устройства, которое встало посреди неё и выдаёт
//! себя за TPM, не закрывает: подлинность ключа хранения здесь не проверяется.
//!
//! Счётчик ([`count`], [`advance`]) помнит, какая запись на диске последняя:
//! он только растёт, и удалённый и созданный заново начинает выше прежнего.
//! Пароля у него нет: чужая система на этой машине может его увеличить или
//! удалить, но вернуть прежнее значение — нет.
//!
//! Рядом — короткая запись ([`record`], [`set_record`]): её видно до того, как
//! открыт ключ и прочитан диск, а тот, кто пишет только диски, её не изменит.
//! Чужая система на этой машине — изменит.
//!
//! Объекты и сессии в памяти TPM (их там единицы) снимаются и после ошибки.

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Чем обмениваться с TPM и откуда брать случайные байты.
pub trait Transport {
    /// Посылает команду и ждёт ответа целиком. `slow` — команда создаёт ключ:
    /// ей по спецификации дано больше времени.
    fn exchange(&self, command: &[u8], slow: bool)
    -> impl Future<Output = Result<Vec<u8>, String>>;
    /// Пауза перед повтором команды, которую TPM попросил повторить.
    fn pause(&self) -> impl Future<Output = ()>;
    fn random(&self, out: &mut [u8]) -> Result<(), String>;
}

/// Регистры политики: драйверы UEFI, загрузчик, Secure Boot, образ, ядро
/// выпуска. Саму прошивку (PCR 0) политика не называет: её обновляет площадка,
/// и машина запиралась бы без участия владельца.
pub const PCRS: [u8; 5] = [2, 4, 7, 9, 11];
/// То же у ядер, которые запечатывали без драйверов UEFI.
pub const OLD_PCRS: [u8; 4] = [4, 7, 9, 11];
/// Наибольший запечатываемый секрет (`MAX_SYM_DATA` в спецификации).
pub const MAX_SECRET: usize = 128;

/// Начало данных события PCR 11, за ним — SHA-256 ядра (`tools/pcr.py`).
pub const RELEASE_TAG: [u8; 16] = *b"WSOS-REL-KERNEL1";

/// Данные события PCR 11 у ядра образа, которое остаётся работать само.
pub const IMAGE_TAG: [u8; 16] = *b"WSOS-IMG-KERNEL1";

/// PCR 11 у ядра выпуска с таким SHA-256; `None` — у ядра образа. Ноля нет ни
/// у кого: он значит, что измерить ядро не вышло, и под него не запечатывают —
/// иначе неизмеренное ядро выпуска получало бы копию ядра образа.
pub fn release_pcr(kernel: Option<&[u8; 32]>) -> [u8; 32] {
    let event = match kernel {
        Some(k) => hash(&[&RELEASE_TAG, k]),
        None => hash(&[&IMAGE_TAG]),
    };
    hash(&[&[0; 32], &event])
}

/// TPM просит повторить команду: она не выполнена.
pub fn busy(rc: u32) -> bool {
    matches!(rc, RC_YIELDED | RC_TESTING | RC_NV_RATE | RC_RETRY)
}

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;

const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15e;
const CC_FLUSH: u32 = 0x165;
const CC_START_SESSION: u32 = 0x176;
const CC_POLICY_PCR: u32 = 0x17f;
const CC_NV_UNDEFINE: u32 = 0x122;
const CC_NV_DEFINE: u32 = 0x12a;
const CC_NV_INCREMENT: u32 = 0x134;
const CC_NV_WRITE: u32 = 0x137;
const CC_NV_READ: u32 = 0x14e;
const CC_NV_READ_PUBLIC: u32 = 0x169;

const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PASSWORD: u32 = 0x4000_0009;

const ALG_AES: u16 = 0x06;
const ALG_KEYEDHASH: u16 = 0x08;
const ALG_SHA256: u16 = 0x0b;
const ALG_NULL: u16 = 0x10;
const ALG_ECC: u16 = 0x23;
const ALG_CFB: u16 = 0x43;
const CURVE_P256: u16 = 0x03;

/// Тип сессии.
const SESSION_HMAC: u8 = 0;
const SESSION_POLICY: u8 = 1;
/// Признаки сессии в команде.
const CONTINUE: u8 = 0x01;
const DECRYPT: u8 = 0x20;
const ENCRYPT: u8 = 0x40;

/// fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, restricted,
/// decrypt: ключ хранения по образцу TCG.
const STORAGE_ATTRIBUTES: u32 = 0x0003_0472;
/// fixedTPM, fixedParent, adminWithPolicy, noDA. Без userWithAuth: пароля,
/// открывающего блок в обход политики, нет.
const SEALED_ATTRIBUTES: u32 = 0x0000_0492;

/// Место счётчика — в области владельца (TCG Registry of Reserved TPM 2.0
/// Handles: 0x01800000–0x01BFFFFF).
const COUNTER: u32 = 0x0180_5753;
/// Счётчик (TPM_NT_COUNTER), authWrite, authRead, noDA.
const COUNTER_ATTRIBUTES: u32 = 0x0204_0014;
/// Место записи и её признаки: обычная, authWrite, authRead, noDA, writeAll —
/// пишется только целиком.
const RECORD: u32 = 0x0180_5754;
const RECORD_ATTRIBUTES: u32 = 0x0204_1004;
/// Отметка «счётчик заводится»: значит только то, что место есть.
const STARTING: u32 = 0x0180_5755;
/// Длина записи.
pub const RECORD_LEN: usize = 96;
/// Признак `written`: счётчик хоть раз увеличен, запись хоть раз сделана.
const WRITTEN: u32 = 0x2000_0000;
/// TPM_RC_HANDLE о первом описателе: такого места в TPM нет.
const RC_NO_INDEX: u32 = 0x18b;

/// «Повтори позже»: TPM занят собой.
const RC_YIELDED: u32 = 0x908;
const RC_TESTING: u32 = 0x90a;
const RC_NV_RATE: u32 = 0x920;
const RC_RETRY: u32 = 0x922;
/// Столько раз повторять команду по просьбе TPM.
pub const RETRIES: u32 = 100;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn mac(key: &[u8]) -> Hmac<Sha256> {
    // Длина ключа у HMAC любая.
    Hmac::new_from_slice(key).unwrap_or_else(|_| unreachable!())
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = mac(key);
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

/// KDFa (часть 1 спецификации, 11.4.10.2) на 256 бит.
fn kdf_a(key: &[u8], label: &[u8], u: &[u8], v: &[u8]) -> Zeroizing<[u8; 32]> {
    let parts: [&[u8]; 6] = [
        &1u32.to_be_bytes(),
        label,
        &[0],
        u,
        v,
        &256u32.to_be_bytes(),
    ];
    Zeroizing::new(hmac(key, &parts))
}

/// KDFe (там же, 11.4.10.3) на 256 бит.
fn kdf_e(z: &[u8], label: &[u8], u: &[u8], v: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hash(&[&1u32.to_be_bytes(), z, label, &[0], u, v]))
}

/// AES-128-CFB; ключ и начальное значение — две половины `key_iv`.
fn cfb(key_iv: &[u8; 32], data: &mut [u8], encrypt: bool) {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let (key, iv) = key_iv.split_at(16);
    let key: [u8; 16] = key.try_into().unwrap_or_default();
    let mut feed: [u8; 16] = iv.try_into().unwrap_or_default();
    let key = Zeroizing::new(key);
    let cipher = aes::Aes128::new((&*key).into());
    for chunk in data.chunks_mut(16) {
        let mut stream = feed.into();
        cipher.encrypt_block(&mut stream);
        for (i, b) in chunk.iter_mut().enumerate() {
            let before = *b;
            *b ^= stream[i];
            // Обратная связь — по шифртексту.
            feed[i] = if encrypt { *b } else { before };
        }
        stream.zeroize();
    }
}

/// Сборка полей команды; буфер затирается: в нём бывает секрет.
#[derive(Default)]
struct Out(Zeroizing<Vec<u8>>);

impl Out {
    fn new() -> Self {
        // С запасом, чтобы рост буфера не оставил копию секрета в куче.
        Self(Zeroizing::new(Vec::with_capacity(1024)))
    }
    fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    fn u16(mut self, v: u16) -> Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn u32(mut self, v: u32) -> Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn raw(mut self, v: &[u8]) -> Self {
        self.0.extend_from_slice(v);
        self
    }
    /// Поле с длиной впереди (TPM2B).
    fn sized(self, v: &[u8]) -> Self {
        self.u16(v.len() as u16).raw(v)
    }
}

/// Разбор ответа.
struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let (now, rest) = self.0.split_at_checked(n).ok_or("bad answer of the TPM")?;
        self.0 = rest;
        Ok(now)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().unwrap_or_default(),
        ))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().unwrap_or_default(),
        ))
    }
    fn sized(&mut self) -> Result<&'a [u8], String> {
        let n = self.u16()?;
        self.take(n.into())
    }
}

/// Выбор регистров `pcrs` в банке SHA-256.
fn selection(pcrs: &[u8]) -> Vec<u8> {
    let mut bits = [0u8; 3];
    for p in pcrs {
        bits[usize::from(p / 8)] |= 1 << (p % 8);
    }
    Out::new()
        .u32(1)
        .u16(ALG_SHA256)
        .u8(3)
        .raw(&bits)
        .0
        .to_vec()
}

/// Политика «эти регистры имеют эти значения» — в порядке [`PCRS`].
pub fn policy(values: &[[u8; 32]; 5]) -> [u8; 32] {
    named(&PCRS, values)
}

/// Политика по [`OLD_PCRS`] из тех же значений.
pub fn old_policy(values: &[[u8; 32]; 5]) -> [u8; 32] {
    named(&OLD_PCRS, &values[1..])
}

fn named(pcrs: &[u8], values: &[[u8; 32]]) -> [u8; 32] {
    let all = hash(&[values.as_flattened()]);
    let code = CC_POLICY_PCR.to_be_bytes();
    hash(&[&[0; 32], &code, &selection(pcrs), &all])
}

/// Имя объекта: алгоритм и хеш открытой части.
fn name(public: &[u8]) -> Vec<u8> {
    Out::new().u16(ALG_SHA256).raw(&hash(&[public])).0.to_vec()
}

fn storage_template() -> Vec<u8> {
    let t = Out::new()
        .u16(ALG_ECC)
        .u16(ALG_SHA256)
        .u32(STORAGE_ATTRIBUTES)
        .sized(&[])
        .u16(ALG_AES)
        .u16(128)
        .u16(ALG_CFB)
        .u16(ALG_NULL)
        .u16(CURVE_P256)
        .u16(ALG_NULL)
        .sized(&[0; 32])
        .sized(&[0; 32]);
    t.0.to_vec()
}

fn sealed_template(policy: &[u8; 32]) -> Vec<u8> {
    let t = Out::new()
        .u16(ALG_KEYEDHASH)
        .u16(ALG_SHA256)
        .u32(SEALED_ATTRIBUTES)
        .sized(policy)
        .u16(ALG_NULL)
        .sized(&[]);
    t.0.to_vec()
}

/// Координаты открытого ключа хранения из его открытой части.
fn storage_point(public: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let mut p = In(public);
    p.take(8)?;
    p.sized()?;
    // Шифр (6), схема (2), кривая (2), KDF (2).
    p.take(12)?;
    let mut part = || -> Result<[u8; 32], String> {
        let v = p.sized()?;
        let mut out = [0; 32];
        // Ведущие нули TPM вправе опустить.
        let at = 32usize.checked_sub(v.len()).ok_or("bad key of the TPM")?;
        out[at..].copy_from_slice(v);
        Ok(out)
    };
    Ok((part()?, part()?))
}

/// Посылает команду, повторяя её по просьбе TPM; возвращает ответ после
/// заголовка.
async fn call(t: &impl Transport, tag: u16, code: u32, body: &[u8]) -> Result<Vec<u8>, String> {
    let answer = attempt(t, tag, code, body).await?;
    answer.map_err(|rc| format!("TPM command {code:#x}: error {rc:#x}"))
}

/// То же; отказ самого TPM — его кодом.
async fn attempt(
    t: &impl Transport,
    tag: u16,
    code: u32,
    body: &[u8],
) -> Result<Result<Vec<u8>, u32>, String> {
    let command = Out::new()
        .u16(tag)
        .u32(10 + body.len() as u32)
        .u32(code)
        .raw(body)
        .0;
    let slow = matches!(code, CC_CREATE_PRIMARY | CC_CREATE);
    for _ in 0..RETRIES {
        let mut answer = t.exchange(&command, slow).await?;
        let mut head = In(&answer);
        head.take(6)?;
        match head.u32()? {
            0 => return Ok(Ok(answer.split_off(10))),
            rc if busy(rc) => t.pause().await,
            rc => return Ok(Err(rc)),
        }
    }
    Err(format!("TPM command {code:#x}: the TPM stays busy"))
}

async fn flush(t: &impl Transport, handle: u32) {
    // Не снялось — объект займёт место до сброса машины; секрета в нём для
    // чужого нет, а сказать о более ранней ошибке важнее.
    let _ = call(t, NO_SESSIONS, CC_FLUSH, &handle.to_be_bytes()).await;
}

/// Пустой пароль в области полномочий команды.
fn no_password(out: Out) -> Out {
    out.u32(9).u32(RS_PASSWORD).u16(0).u8(0).u16(0)
}

/// Ключ хранения TPM: один и тот же, пока у TPM не сменили владельца.
struct Storage {
    handle: u32,
    name: Vec<u8>,
    point: ([u8; 32], [u8; 32]),
}

impl Storage {
    async fn open(t: &impl Transport) -> Result<Self, String> {
        let body = no_password(Out::new().u32(RH_OWNER))
            // Ни пароля, ни данных.
            .u16(4)
            .u32(0)
            .sized(&storage_template())
            .u16(0)
            .u32(0);
        let answer = call(t, SESSIONS, CC_CREATE_PRIMARY, &body.0).await?;
        let mut a = In(&answer);
        let handle = a.u32()?;
        let parse = |mut a: In| {
            a.u32()?;
            let public = a.sized()?;
            Ok((name(public), storage_point(public)?))
        };
        match parse(a) {
            Ok((name, point)) => Ok(Self {
                handle,
                name,
                point,
            }),
            Err(e) => {
                flush(t, handle).await;
                Err(e)
            }
        }
    }
}

/// Сессия с солью: её ключа на шине нет.
struct Session {
    handle: u32,
    key: Zeroizing<[u8; 32]>,
    caller: [u8; 32],
    tpm: Vec<u8>,
}

impl Session {
    async fn open(t: &impl Transport, storage: &Storage, kind: u8) -> Result<Self, String> {
        let (salt, point) = salt(t, &storage.point)?;
        let mut caller = [0; 32];
        t.random(&mut caller)?;
        let body = Out::new()
            .u32(storage.handle)
            .u32(RH_NULL)
            .sized(&caller)
            .sized(&point)
            .u8(kind)
            .u16(ALG_AES)
            .u16(128)
            .u16(ALG_CFB)
            .u16(ALG_SHA256);
        let answer = call(t, NO_SESSIONS, CC_START_SESSION, &body.0).await?;
        let mut a = In(&answer);
        let handle = a.u32()?;
        match a.sized() {
            Ok(tpm) => Ok(Self {
                handle,
                key: kdf_a(&salt[..], b"ATH", tpm, &caller),
                caller,
                tpm: tpm.to_vec(),
            }),
            Err(e) => {
                flush(t, handle).await;
                Err(e)
            }
        }
    }

    /// Команда с одним объектом под этой сессией. С [`DECRYPT`] первый
    /// параметр шифруется, с [`ENCRYPT`] — расшифровывается в ответе.
    /// Возвращает параметры ответа.
    async fn run(
        &mut self,
        t: &impl Transport,
        code: u32,
        object: (u32, &[u8]),
        first: &[u8],
        rest: &[u8],
        attributes: u8,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        t.random(&mut self.caller)?;
        let mut params = Out::new();
        if !first.is_empty() {
            params = params.sized(first);
            if attributes & DECRYPT != 0 {
                let key = kdf_a(&self.key[..], b"CFB", &self.caller, &self.tpm);
                cfb(&key, &mut params.0[2..], true);
            }
        }
        let params = params.raw(rest).0;
        let attributes = attributes | CONTINUE;
        let sum = hash(&[&code.to_be_bytes(), object.1, &params]);
        let proof = hmac(
            &self.key[..],
            &[&sum, &self.caller, &self.tpm, &[attributes]],
        );
        let body = Out::new()
            .u32(object.0)
            .u32(4 + 2 + 32 + 1 + 2 + 32)
            .u32(self.handle)
            .sized(&self.caller)
            .u8(attributes)
            .sized(&proof)
            .raw(&params);
        let answer = call(t, SESSIONS, code, &body.0).await?;
        let mut a = In(&answer);
        let len = a.u32()? as usize;
        let mut params = Zeroizing::new(a.take(len)?.to_vec());
        self.tpm = a.sized()?.to_vec();
        let flags = a.take(1)?;
        let sum = hash(&[&0u32.to_be_bytes(), &code.to_be_bytes(), &params]);
        let mut check = mac(&self.key[..]);
        [&sum[..], &self.tpm, &self.caller, flags]
            .iter()
            .for_each(|p| check.update(p));
        check
            .verify_slice(a.sized()?)
            .map_err(|_| "the answer of the TPM is forged or damaged")?;
        if attributes & ENCRYPT != 0 {
            let len = usize::from(In(&params).u16()?);
            let key = kdf_a(&self.key[..], b"CFB", &self.tpm, &self.caller);
            let data = params.get_mut(2..2 + len).ok_or("bad answer of the TPM")?;
            cfb(&key, data, false);
        }
        Ok(params)
    }
}

/// Соль сессии и точка, по которой её получит TPM.
fn salt(
    t: &impl Transport,
    (x, y): &([u8; 32], [u8; 32]),
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), String> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let theirs = Out::new().u8(4).raw(x).raw(y).0;
    let theirs = p256::PublicKey::from_sec1_bytes(&theirs).map_err(|_| "bad key of the TPM")?;
    let mut seed = Zeroizing::new([0; 32]);
    let own = loop {
        t.random(&mut seed[..])?;
        // Не подходит одно значение из 2^32: ноль или больше порядка группы.
        if let Ok(key) = p256::SecretKey::from_slice(&seed[..]) {
            break key;
        }
    };
    let shared = p256::ecdh::diffie_hellman(own.to_nonzero_scalar(), theirs.as_affine());
    let point = own.public_key().to_sec1_point(false);
    let (Some(px), Some(py)) = (point.x(), point.y()) else {
        return Err("bad key of the TPM".into());
    };
    let salt = kdf_e(shared.raw_secret_bytes(), b"SECRET", px, x);
    Ok((salt, Out::new().sized(px).sized(py).0.to_vec()))
}

/// Запечатывает секрет под каждую политику. Блоки — в том же порядке; каждый
/// несёт закрытую и открытую части, хранить их можно где угодно.
pub async fn seal(
    t: &impl Transport,
    secret: &[u8],
    policies: &[[u8; 32]],
) -> Result<Vec<Vec<u8>>, String> {
    if secret.is_empty() || secret.len() > MAX_SECRET {
        return Err("bad length of the secret".into());
    }
    let storage = Storage::open(t).await?;
    let mut out = Vec::new();
    let mut result = Ok(());
    match Session::open(t, &storage, SESSION_HMAC).await {
        Ok(mut session) => {
            for policy in policies {
                match create(t, &storage, &mut session, secret, policy).await {
                    Ok(blob) => out.push(blob),
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
            }
            flush(t, session.handle).await;
        }
        Err(e) => result = Err(e),
    }
    flush(t, storage.handle).await;
    result.map(|()| out)
}

async fn create(
    t: &impl Transport,
    storage: &Storage,
    session: &mut Session,
    secret: &[u8],
    policy: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let public = sealed_template(policy);
    // Пароля нет, данные — секрет.
    let sensitive = Out::new().sized(&[]).sized(secret).0;
    // Без сопроводительных данных и без записи PCR.
    let rest = Out::new().sized(&public).u16(0).u32(0).0;
    let object = (storage.handle, &storage.name[..]);
    let answer = session
        .run(t, CC_CREATE, object, &sensitive, &rest, DECRYPT)
        .await?;
    let mut a = In(&answer);
    let private = a.sized()?;
    let made = a.sized()?;
    // Открытую часть TPM дополняет сам; политика и признаки — наши.
    if !made.starts_with(&public[..public.len() - 2]) {
        return Err("the TPM sealed under another policy".into());
    }
    Ok(Out::new().sized(private).sized(made).0.to_vec())
}

/// Открывает блок, запечатанный под регистры `pcrs` ([`PCRS`] или
/// [`OLD_PCRS`]). Другие их значения или другой TPM — ошибка.
pub async fn unseal(
    t: &impl Transport,
    blob: &[u8],
    pcrs: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut b = In(blob);
    let (_, public) = (b.sized()?, b.sized()?);
    let name = name(public);
    if !b.0.is_empty() {
        return Err("bad sealed key".into());
    }
    let storage = Storage::open(t).await?;
    let out = open_blob(t, &storage, blob, &name, pcrs).await;
    flush(t, storage.handle).await;
    out
}

async fn open_blob(
    t: &impl Transport,
    storage: &Storage,
    blob: &[u8],
    name: &[u8],
    pcrs: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let body = no_password(Out::new().u32(storage.handle)).raw(blob).0;
    let answer = call(t, SESSIONS, CC_LOAD, &body).await?;
    let object = In(&answer).u32()?;
    let out = match Session::open(t, storage, SESSION_POLICY).await {
        Ok(mut session) => {
            let out = unseal_loaded(t, &mut session, (object, name), pcrs).await;
            flush(t, session.handle).await;
            out
        }
        Err(e) => Err(e),
    };
    flush(t, object).await;
    out
}

async fn unseal_loaded(
    t: &impl Transport,
    session: &mut Session,
    object: (u32, &[u8]),
    pcrs: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    // Значения TPM берёт из своих регистров.
    let body = Out::new().u32(session.handle).u16(0).raw(&selection(pcrs)).0;
    call(t, NO_SESSIONS, CC_POLICY_PCR, &body).await?;
    let answer = session.run(t, CC_UNSEAL, object, &[], &[], ENCRYPT).await?;
    Ok(Zeroizing::new(In(&answer).sized()?.to_vec()))
}

/// Счётчик в TPM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    Absent,
    /// Создан, но ни разу не увеличен: значения ещё нет.
    Unused,
    At(u64),
}

/// Есть ли место `index` с признаками `expected`: `None` — нет, иначе — писали
/// ли в него.
async fn written(t: &impl Transport, index: u32, expected: u32) -> Result<Option<bool>, String> {
    let public = match attempt(t, NO_SESSIONS, CC_NV_READ_PUBLIC, &index.to_be_bytes()).await? {
        Ok(answer) => answer,
        Err(RC_NO_INDEX) => return Ok(None),
        Err(rc) => return Err(format!("TPM command {CC_NV_READ_PUBLIC:#x}: error {rc:#x}")),
    };
    let mut p = In(In(&public).sized()?);
    p.take(4 + 2)?;
    let attributes = p.u32()?;
    if attributes & !WRITTEN != expected {
        return Err(format!("the place {index:#x} in the TPM is taken by something else"));
    }
    Ok(Some(attributes & WRITTEN != 0))
}

/// Первые `N` байт места `index`: читает по его паролю, он пустой.
async fn read<const N: usize>(t: &impl Transport, index: u32) -> Result<[u8; N], String> {
    let body = no_password(Out::new().u32(index).u32(index)).u16(N as u16).u16(0).0;
    let answer = call(t, SESSIONS, CC_NV_READ, &body).await?;
    let mut a = In(&answer);
    a.u32()?;
    Ok(a.sized()?.try_into().map_err(|_| "bad answer of the TPM")?)
}

/// Создаёт место в области владельца.
async fn define(t: &impl Transport, index: u32, attributes: u32, len: u16) -> Result<(), String> {
    let public = Out::new()
        .u32(index)
        .u16(ALG_SHA256)
        .u32(attributes)
        .sized(&[])
        .u16(len)
        .0;
    let body = no_password(Out::new().u32(RH_OWNER)).sized(&[]).sized(&public).0;
    call(t, SESSIONS, CC_NV_DEFINE, &body).await.map(|_| ())
}

pub async fn count(t: &impl Transport) -> Result<Count, String> {
    Ok(match written(t, COUNTER, COUNTER_ATTRIBUTES).await? {
        None => Count::Absent,
        Some(false) => Count::Unused,
        Some(true) => Count::At(u64::from_be_bytes(read(t, COUNTER).await?)),
    })
}

/// Создаёт счётчик; значение у него появится с первым [`advance`].
pub async fn make_counter(t: &impl Transport) -> Result<(), String> {
    define(t, COUNTER, COUNTER_ATTRIBUTES, 8).await
}

/// Увеличивает счётчик и возвращает новое значение.
pub async fn advance(t: &impl Transport) -> Result<u64, String> {
    let body = no_password(Out::new().u32(COUNTER).u32(COUNTER)).0;
    call(t, SESSIONS, CC_NV_INCREMENT, &body).await?;
    match count(t).await? {
        Count::At(value) => Ok(value),
        _ => Err("the counter of the TPM has no value".into()),
    }
}

/// Заводится ли счётчик: [`start`] был, а [`started`] — ещё нет.
pub async fn starting(t: &impl Transport) -> Result<bool, String> {
    Ok(written(t, STARTING, RECORD_ATTRIBUTES).await?.is_some())
}

/// Счётчик начинают заводить: до [`started`] его значение ничего не доказывает.
pub async fn start(t: &impl Transport) -> Result<(), String> {
    if starting(t).await? {
        return Ok(());
    }
    define(t, STARTING, RECORD_ATTRIBUTES, 1).await
}

pub async fn started(t: &impl Transport) -> Result<(), String> {
    if !starting(t).await? {
        return Ok(());
    }
    let body = no_password(Out::new().u32(RH_OWNER).u32(STARTING)).0;
    call(t, SESSIONS, CC_NV_UNDEFINE, &body).await.map(|_| ())
}

/// Запись в TPM; `None` — её ещё не делали.
pub async fn record(t: &impl Transport) -> Result<Option<[u8; RECORD_LEN]>, String> {
    match written(t, RECORD, RECORD_ATTRIBUTES).await? {
        Some(true) => read(t, RECORD).await.map(Some),
        _ => Ok(None),
    }
}

/// Заменяет запись целиком, а нет её — создаёт.
pub async fn set_record(t: &impl Transport, data: &[u8; RECORD_LEN]) -> Result<(), String> {
    if written(t, RECORD, RECORD_ATTRIBUTES).await?.is_none() {
        define(t, RECORD, RECORD_ATTRIBUTES, RECORD_LEN as u16).await?;
    }
    let body = no_password(Out::new().u32(RECORD).u32(RECORD)).sized(data).u16(0).0;
    call(t, SESSIONS, CC_NV_WRITE, &body).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AES-128-CFB128 из NIST SP 800-38A, F.3.13.
    #[test]
    fn cfb_matches_the_standard() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let key_iv = hex("2b7e151628aed2a6abf7158809cf4f3c000102030405060708090a0b0c0d0e0f");
        let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let sealed = hex("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b");
        let key_iv: [u8; 32] = key_iv.try_into().unwrap();
        for len in [0, 1, 15, 16, 17, 32] {
            let mut data = plain[..len].to_vec();
            cfb(&key_iv, &mut data, true);
            assert_eq!(data, sealed[..len]);
            cfb(&key_iv, &mut data, false);
            assert_eq!(data, plain[..len]);
        }
    }

    #[test]
    fn short_answers_are_errors() {
        assert!(In(&[0, 5, 1]).sized().is_err());
        assert!(In(&[0]).u16().is_err());
        assert!(storage_point(&[0; 11]).is_err());
        let mut long = storage_template();
        let at = long.len() - 68;
        long.splice(at..at + 2, [0, 33]);
        long.push(0);
        assert!(storage_point(&long).is_err());
    }

    #[test]
    fn policy_depends_on_every_register() {
        let base = [[0; 32]; 5];
        let mut seen = alloc::vec![policy(&base)];
        for i in 0..5 {
            let mut v = base;
            v[i][31] = 1;
            seen.push(policy(&v));
        }
        let mut driver = base;
        driver[0][31] = 1;
        assert_eq!(old_policy(&base), old_policy(&driver));
        seen.push(old_policy(&base));
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 7);
    }
}
