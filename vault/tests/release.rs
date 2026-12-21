//! Подпись выпуска (`kernel/src/release.rs`): текст `ssh-keygen -Y sign -n
//! wsos-release` разбирается (`wsos_manifest::release::SshSig`) и
//! проверяется Ed25519 так же, как в ядре. Фикстуры сделаны ssh-keygen.

use sha2::Digest;
use wsos_manifest::keys::Key;
use wsos_manifest::release::{Hash, NAMESPACE, SshSig};
use wsos_vault::ed25519_verify;

const PAYLOAD: &[u8] = include_bytes!("../../manifest/tests/fixtures/release-payload.bin");
const SIG: &str = include_str!("../../manifest/tests/fixtures/release-payload.sig");
const SIG_FILE_NS: &str = include_str!("../../manifest/tests/fixtures/release-payload-file-ns.sig");
const KEY: &str = include_str!("../../manifest/tests/fixtures/release-key.pub");
const OTHER: &str = include_str!("../../manifest/tests/fixtures/release-other.pub");

/// Как в ядре: ключ — доверенный, пространство имён — `wsos-release`,
/// подпись над хешем файла.
fn check(sig: &str, trusted: &str, payload: &[u8]) -> Result<(), &'static str> {
    let s = SshSig::parse(sig)?;
    let trusted = Key::parse(trusted)?.key;
    if s.key != trusted {
        return Err("not signed by the release key");
    }
    if s.namespace != NAMESPACE {
        return Err("namespace");
    }
    let digest = match s.hash {
        Hash::Sha512 => sha2::Sha512::digest(payload).to_vec(),
        Hash::Sha256 => sha2::Sha256::digest(payload).to_vec(),
    };
    if ed25519_verify(&s.key, &s.signed_data(&digest), &s.signature) {
        Ok(())
    } else {
        Err("bad signature")
    }
}

#[test]
fn ssh_keygen_signature_verifies() {
    let s = SshSig::parse(SIG).unwrap();
    assert_eq!(s.namespace, "wsos-release");
    assert_eq!(s.hash, Hash::Sha512);
    check(SIG, KEY, PAYLOAD).unwrap();
}

#[test]
fn wrong_key_namespace_or_payload_is_refused() {
    assert_eq!(
        check(SIG, OTHER, PAYLOAD),
        Err("not signed by the release key")
    );
    assert_eq!(check(SIG_FILE_NS, KEY, PAYLOAD), Err("namespace"));
    let mut changed = PAYLOAD.to_vec();
    changed[100] ^= 1;
    assert_eq!(check(SIG, KEY, &changed), Err("bad signature"));
    // Подпись испорчена: один бит.
    let mut s = SshSig::parse(SIG).unwrap();
    s.signature[10] ^= 1;
    let digest = sha2::Sha512::digest(PAYLOAD);
    assert!(!ed25519_verify(
        &s.key,
        &s.signed_data(&digest),
        &s.signature
    ));
    assert!(SshSig::parse("no signature here").is_err());
}
