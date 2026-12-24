//! Подпись закрытым ключом: запроса (`algorithm` в `[hmac.*]`) и токена JWT
//! (`grant = "jwt"`). Ключ — PEM в секрете, программа его не видит.

use crate::https::Res;
use ring::rand::SystemRandom;
use ring::signature::{
    self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair,
    Ed25519KeyPair, RsaKeyPair,
};
use wsos_manifest::keys::base64_decode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// RSASSA-PKCS1-v1_5 с SHA-256 — RS256.
    Rsa,
    /// RSASSA-PSS с SHA-256 — PS256.
    RsaPss,
    /// ECDSA P-256 с SHA-256, подпись в DER.
    Ecdsa,
    /// То же, подпись — r и s подряд, как в ES256.
    EcdsaRaw,
    Ed25519,
}

/// Подписывает `text` ключом `pem`; `name` — секрет, для ошибок.
pub fn sign(algorithm: Algorithm, name: &str, pem: &str, text: &[u8]) -> Res<Vec<u8>> {
    let bad = |what: &str| format!("secret {name}: {what}");
    let der = der(pem).ok_or_else(|| bad("a key in PEM (BEGIN PRIVATE KEY, PKCS#8) is expected"))?;
    let random = SystemRandom::new();
    let rsa = |how: &'static dyn signature::RsaEncoding| {
        let key = RsaKeyPair::from_pkcs8(&der)
            .map_err(|_| bad("not an RSA key of 2048 bits or more"))?;
        let mut out = vec![0; key.public().modulus_len()];
        key.sign(how, &random, text, &mut out)
            .map_err(|_| bad("cannot sign"))?;
        Ok(out)
    };
    let ecdsa = |how| {
        let key = EcdsaKeyPair::from_pkcs8(how, &der, &random)
            .map_err(|_| bad("not a P-256 key"))?;
        let out = key.sign(&random, text).map_err(|_| bad("cannot sign"))?;
        Ok(out.as_ref().to_vec())
    };
    match algorithm {
        Algorithm::Rsa => rsa(&signature::RSA_PKCS1_SHA256),
        Algorithm::RsaPss => rsa(&signature::RSA_PSS_SHA256),
        Algorithm::Ecdsa => ecdsa(&ECDSA_P256_SHA256_ASN1_SIGNING),
        Algorithm::EcdsaRaw => ecdsa(&ECDSA_P256_SHA256_FIXED_SIGNING),
        Algorithm::Ed25519 => {
            // OpenSSL пишет ключ без открытой половины.
            let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
                .map_err(|_| bad("not an Ed25519 key"))?;
            Ok(key.sign(text).as_ref().to_vec())
        }
    }
}

fn der(pem: &str) -> Option<Vec<u8>> {
    let text: String = pem
        .trim()
        .strip_prefix("-----BEGIN PRIVATE KEY-----")?
        .strip_suffix("-----END PRIVATE KEY-----")?
        .split_ascii_whitespace()
        .collect();
    base64_decode(&text)
}

#[cfg(test)]
pub mod tests {
    use super::super::scratch;
    use super::*;
    use std::process::Command;

    /// Ключ от openssl: PEM закрытого и файл открытого.
    pub fn new_key(dir: &std::path::Path, kind: &[&str]) -> String {
        let path = |name: &str| dir.join(name).display().to_string();
        openssl(&[&["genpkey", "-out", &path("key.pem")], kind].concat());
        openssl(&["pkey", "-in", &path("key.pem"), "-pubout", "-out", &path("public.pem")]);
        std::fs::read_to_string(path("key.pem")).unwrap()
    }

    fn openssl(args: &[&str]) {
        let done = Command::new("openssl").args(args).output().unwrap();
        assert!(done.status.success(), "{args:?}: {done:?}");
    }

    const P256: [&str; 4] = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"];

    /// Подпись сверяет openssl.
    #[test]
    fn openssl_accepts_the_signatures() {
        let dir = scratch("signer");
        let path = |name: &str| dir.join(name).display().to_string();
        let (text, tag, public) = (path("text"), path("tag"), path("public.pem"));
        std::fs::write(&text, "GET/v1/balance").unwrap();
        let check = |a: Algorithm, pem: &str, how: &[&str]| {
            let out = sign(a, "k", pem, b"GET/v1/balance").unwrap();
            std::fs::write(&tag, &out).unwrap();
            let common = ["-signature", &tag, &text];
            let dgst = ["dgst", "-sha256", "-verify", &public];
            openssl(&[&dgst[..], how, &common].concat());
            out
        };
        let rsa = new_key(&dir, &["-algorithm", "RSA"]);
        check(Algorithm::Rsa, &rsa, &[]);
        let pss = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"];
        check(Algorithm::RsaPss, &rsa, &pss);

        let ec = new_key(&dir, &P256);
        check(Algorithm::Ecdsa, &ec, &[]);
        let raw = sign(Algorithm::EcdsaRaw, "k", &ec, b"GET/v1/balance").unwrap();
        assert_eq!(raw.len(), 64);
        // Из r и s собирается DER, который понимает openssl.
        let number = |n: &[u8]| {
            let from = n.iter().position(|b| *b != 0).unwrap();
            let pad = if n[from] & 0x80 != 0 { &[0][..] } else { &[] };
            let n = [pad, &n[from..]].concat();
            [&[2, n.len() as u8][..], &n].concat()
        };
        let body = [number(&raw[..32]), number(&raw[32..])].concat();
        std::fs::write(&tag, [&[0x30, body.len() as u8][..], &body].concat()).unwrap();
        openssl(&["dgst", "-sha256", "-verify", &public, "-signature", &tag, &text]);

        let ed = new_key(&dir, &["-algorithm", "ED25519"]);
        std::fs::write(&tag, sign(Algorithm::Ed25519, "k", &ed, b"GET/v1/balance").unwrap()).unwrap();
        openssl(&[
            "pkeyutl", "-verify", "-pubin", "-inkey", &public, "-rawin", "-in", &text, "-sigfile", &tag,
        ]);

        for (a, pem, want) in [
            (Algorithm::Rsa, &ec, "not an RSA key"),
            (Algorithm::Ecdsa, &rsa, "not a P-256 key"),
            (Algorithm::Ed25519, &ec, "not an Ed25519 key"),
            (Algorithm::Rsa, &rsa.replace("PRIVATE", "RSA PRIVATE"), "PKCS#8"),
            (Algorithm::Rsa, &String::new(), "PKCS#8"),
        ] {
            let e = sign(a, "k", pem, b"x").unwrap_err();
            assert!(e.starts_with("secret k: ") && e.contains(want), "{e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
