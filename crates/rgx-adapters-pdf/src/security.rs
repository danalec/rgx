// SPDX-License-Identifier: AGPL-3.0-only

//! PDF `/Standard` security handler (ISO 32000-1 §7.6.3 R2–R4, ISO 32000-2 §7.6.4.3 R6)
//! for empty user passwords. Non-standard filters, public-key handlers, R5 (no `/U` tag),
//! and keys that fail `/U` verification are declined.

use alloc::string::String;
use alloc::vec::Vec;

use rgx_core::crypt::md5::{self, Md5};
use rgx_core::crypt::{aes, rc4, sha512};
use rgx_core::sha256::Sha256;

use crate::pdf_full::{PdfError, PdfObject};

/// Standard 32-byte password padding string (ISO 32000-1 Table 20; also R2 `/U` plaintext).
const PASSWORD_PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

/// Stream/string cipher selected by `/V` in `/Encrypt`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Method {
    /// `/V` 1 (40-bit, `/Length` 40) and `/V` 2 (up to 128-bit).
    Rc4,
    /// `/V` 4 — AES-128 in CBC, with a per-object key.
    AesV2,
    /// `/V` 5 — AES-256 in CBC, with a per-object key.
    AesV3,
}

impl Method {
    fn from_v(v: i64) -> Option<Method> {
        match v {
            1 | 2 => Some(Method::Rc4),
            4 => Some(Method::AesV2),
            5 => Some(Method::AesV3),
            // `/V` 0 (unencrypted) and `/V` 3 (unpublished) are declined.
            _ => None,
        }
    }

    /// File key byte length for `/V` (defaulting absent `/Length` to 40 bits).
    fn key_len(version: i64, length_bits: Option<i64>) -> usize {
        match version {
            1 => 5,
            5 => 32,
            _ => (length_bits.unwrap_or(40) / 8).clamp(5, 16) as usize,
        }
    }
}

/// Reason a PDF could not be decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    /// Missing or invalid `/Encrypt` entry.
    Malformed(&'static str),
    /// Derived empty-password key did not match `/U`.
    PasswordRequired,
    /// A scheme this module does not implement, named.
    Unsupported(&'static str),
}

impl From<SecurityError> for PdfError {
    fn from(e: SecurityError) -> Self {
        match e {
            SecurityError::Malformed(m) => PdfError::Security(m),
            SecurityError::PasswordRequired => PdfError::Security("non-empty user password"),
            SecurityError::Unsupported(m) => PdfError::Security(m),
        }
    }
}

/// Verified file encryption key (`Debug` redacts key bytes).
pub struct Security {
    pub(crate) key: Vec<u8>,
    method: Method,
    revision: u32,
    /// File key byte length from `/Length`, preserved for Algorithm 1 per-object key derivation.
    key_len: usize,
}

impl Security {
    /// Derive a decryptor from the `/Encrypt` dictionary and the document's
    /// first file identifier.
    pub fn new(encrypt: &[(String, PdfObject)], id: &[u8]) -> Result<Security, SecurityError> {
        match PdfObject::dict_get(encrypt, "Filter") {
            Some(PdfObject::Name(n)) if n.as_str() == "Standard" => {}
            Some(PdfObject::Name(n)) if n.as_str() == "Adobe.PubSec" => {
                return Err(SecurityError::Unsupported("Adobe.PubSec"));
            }
            Some(PdfObject::Name(_)) => {
                return Err(SecurityError::Unsupported("non-standard handler"));
            }
            // An absent `/Filter` is legal and means Standard.
            _ => {}
        }

        let revision = dict_int(encrypt, "R").unwrap_or(0) as u32;
        let version = dict_int(encrypt, "V").unwrap_or(0);
        let method = Method::from_v(version).ok_or(SecurityError::Unsupported("unsupported /V"))?;
        match (version, revision) {
            (1 | 2 | 4, 2..=4) | (5, 6) => {}
            (_, 5) => return Err(SecurityError::Unsupported("revision 5")),
            _ => return Err(SecurityError::Unsupported("incompatible /V and /R")),
        }

        let key = match revision {
            2..=4 => Self::derive_legacy(encrypt, revision, id)?,
            6 => Self::derive_r6(encrypt)?,
            _ => return Err(SecurityError::Unsupported("unsupported /R")),
        };

        let key_len = Method::key_len(
            dict_int(encrypt, "V").unwrap_or(1),
            dict_int(encrypt, "Length"),
        );
        Ok(Security {
            key,
            method,
            revision,
            key_len,
        })
    }

    /// ISO 32000-1 Algorithm 2, followed by the `/U` proof of Algorithm 4
    /// (revision 2) or Algorithm 5 (revision 3 and greater).
    fn derive_legacy(
        encrypt: &[(String, PdfObject)],
        revision: u32,
        id: &[u8],
    ) -> Result<Vec<u8>, SecurityError> {
        let key_len = Method::key_len(
            dict_int(encrypt, "V").unwrap_or(1),
            dict_int(encrypt, "Length"),
        );
        let u = string_field(encrypt, "U").ok_or(SecurityError::Malformed("no /U"))?;
        let o = string_field(encrypt, "O").ok_or(SecurityError::Malformed("no /O"))?;
        let p = dict_int(encrypt, "P").ok_or(SecurityError::Malformed("no /P"))?;

        let mut h = Md5::new();
        h.update(&PASSWORD_PAD); // (a): an empty password is the padding itself
        h.update(&o); // (b)
        h.update(&(p as u32).to_le_bytes()); // (c): 32-bit, low byte first
        h.update(id); // (d)
        // (e) R4+ appends 0xFFFFFFFF when `/EncryptMetadata` is false.
        if revision >= 4 && !metadata_is_encrypted(encrypt) {
            h.update(&[0xFF, 0xFF, 0xFF, 0xFF]);
        }
        let mut digest = h.finalize(); // (f)
        if key_len > digest.len() {
            return Err(SecurityError::Unsupported("invalid legacy key length"));
        }

        // (g) R3+ runs 50 rounds truncated to `key_len` bytes.
        if revision >= 3 {
            for _ in 0..50 {
                digest = md5::hash(&digest[..key_len]);
            }
        }
        let key = digest[..key_len].to_vec(); // (h)

        if !u_proves(&key, revision, id, &u) {
            return Err(SecurityError::PasswordRequired);
        }
        Ok(key)
    }

    /// ISO 32000-2 Algorithm 2.A + 2.B, reached from an empty user password.
    fn derive_r6(encrypt: &[(String, PdfObject)]) -> Result<Vec<u8>, SecurityError> {
        let u = string_field(encrypt, "U").ok_or(SecurityError::Malformed("no /U"))?;
        // `/U` holds 32-byte hash || 8-byte validation salt || 8-byte key salt.
        if u.len() < 48 {
            return Err(SecurityError::Malformed("short /U"));
        }
        let validation = hardened_hash(6, b"", &u[32..40], &[])?;
        if validation[..32] != u[..32] {
            return Err(SecurityError::PasswordRequired);
        }

        let intermediate = hardened_hash(6, b"", &u[40..48], &[])?;
        let ue = string_field(encrypt, "UE").ok_or(SecurityError::Malformed("no /UE"))?;
        // `/UE` is bare AES-256-CBC ciphertext with an implicit zero IV; prepend `[0; 16]` for `cbc_decrypt_no_pad`.
        if ue.len() % 16 != 0 || ue.is_empty() {
            return Err(SecurityError::Malformed("bad /UE"));
        }
        let mut buf = Vec::with_capacity(16 + ue.len());
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&ue);
        aes::cbc_decrypt_nopad(&intermediate, &buf).map_err(|_| SecurityError::Malformed("bad /UE"))
    }

    /// Derive per-object key (ISO 32000-1 §7.6.2 Algorithm 1 for `/V` <= 4; Algorithm 1.A identity for `/V` 5).
    /// RC4 and AES-128 both mix `(num, gen_num)`, and AES-128 appends `sAlT` to the running MD5 state.
    pub(crate) fn object_key(&self, num: u32, gen_num: u16) -> Vec<u8> {
        let n = if self.revision <= 2 { 5 } else { self.key_len };
        let take = (n + 5).min(16);
        match self.method {
            // Algorithm 1.A: the file key, whole, for `/V` 5.
            Method::AesV3 => self.key.clone(),
            Method::Rc4 => self.derive_object_digest(&self.key[..n], num, gen_num)[..take].to_vec(),
            Method::AesV2 => {
                let mut h = md5::Md5::new();
                h.update(&self.key[..n]);
                h.update(&num_le(num));
                h.update(&gen_num.to_le_bytes());
                h.update(b"sAlT");
                h.finalize()[..take].to_vec()
            }
        }
    }

    /// MD5(`key[..key_len]` || `num` LE24 || `gen` LE16) for Algorithm 1.
    fn derive_object_digest(&self, key: &[u8], num: u32, gen_num: u16) -> [u8; 16] {
        let mut h = md5::Md5::new();
        h.update(key);
        h.update(&num_le(num));
        h.update(&gen_num.to_le_bytes());
        h.finalize()
    }

    /// Decrypt stream bytes (runs before `/Filter` decompression).
    pub fn decrypt_stream(&self, num: u32, gen_num: u16, data: &[u8]) -> Option<Vec<u8>> {
        let key = self.object_key(num, gen_num);
        match self.method {
            Method::Rc4 => Some(rc4::rc4(&key, data)),
            // The IV is not stored anywhere: it is the first block of the
            // stream itself.
            Method::AesV2 | Method::AesV3 => aes::cbc_decrypt_padded(&key, data).ok(),
        }
    }

    /// Decrypt string bytes (ISO 32000-1 §7.6.2; R2/R3 strings with `len <= key_len` are unencrypted).
    pub fn decrypt_string(&self, num: u32, gen_num: u16, data: &[u8]) -> Option<Vec<u8>> {
        if self.revision <= 3 && data.len() <= self.key.len() {
            return Some(data.to_vec());
        }
        self.decrypt_stream(num, gen_num, data)
    }
}

/// Verify candidate key against `/U` (ISO 32000-1 Algorithm 6, applying the 20-round RC4 chain forward).
fn u_proves(key: &[u8], revision: u32, id: &[u8], u: &[u8]) -> bool {
    if revision == 2 {
        return rc4::rc4(key, &PASSWORD_PAD) == u;
    }
    let mut h = Md5::new();
    h.update(&PASSWORD_PAD);
    h.update(id);
    let mut e: Vec<u8> = h.finalize().to_vec();
    for i in 0..20u8 {
        let k: Vec<u8> = key.iter().map(|b| b ^ i).collect();
        e = rc4::rc4(&k, &e);
    }
    // R3+ defines only the first 16 bytes of `/U`; trailing 16 bytes are arbitrary padding.
    u.len() >= 16 && e == u[..16]
}

/// ISO 32000-2 Algorithm 2.A + 2.B hardened hash for R6 key derivation.
fn hardened_hash(
    revision: u32,
    password: &[u8],
    salt: &[u8],
    udata: &[u8],
) -> Result<Vec<u8>, SecurityError> {
    // Algorithm 2.A: the initial hash over password, salt and user data.
    let mut k = Sha256::hash(&[password, salt, udata].concat()).to_vec();

    if revision < 6 {
        return Ok(k[..32].to_vec());
    }

    // Algorithm 2.B step (b). `count` is 1-based, matching the spec's own
    // termination test, which compares the last byte of E against `count - 32`.
    let mut count: u32 = 0;
    loop {
        count += 1;

        // (b)(1): K1 = 64 repetitions of password || K || udata.
        let mut k1 = Vec::new();
        for _ in 0..64 {
            k1.extend_from_slice(password);
            k1.extend_from_slice(&k);
            k1.extend_from_slice(udata);
        }

        // (b)(2) Unpadded AES-128-CBC using key `K[..16]` and IV `K[16..32]` (`K1` is always block-aligned).
        let mut aes_key = [0u8; 16];
        let mut aes_iv = [0u8; 16];
        aes_key.copy_from_slice(&k[..16]);
        aes_iv.copy_from_slice(&k[16..32]);
        let mut e = aes::cbc_encrypt_nopad(&aes_key, &aes_iv, &k1)
            .map_err(|_| SecurityError::Malformed("unaligned key schedule"))?;
        // Strip prepended IV block so `E` contains ciphertext only (`E.last()` drives termination).
        if e.len() < 16 {
            return Err(SecurityError::Malformed("short cipher block"));
        }
        e.drain(..16);

        // (b)(3) Sum of the first 16 bytes of `E` mod 3 selects SHA-256 / SHA-384 / SHA-512.
        k = match e[..16].iter().map(|b| *b as u32).sum::<u32>() % 3 {
            0 => Sha256::hash(&e).to_vec(),
            1 => sha512::hash384(&e).to_vec(),
            _ => sha512::hash512(&e).to_vec(),
        };

        if count >= 64 && e[e.len() - 1] as u32 <= count - 32 {
            break;
        }
    }
    Ok(k[..32].to_vec())
}

fn dict_int(dict: &[(String, PdfObject)], key: &str) -> Option<i64> {
    match PdfObject::dict_get(dict, key) {
        Some(PdfObject::Int(v)) => Some(*v),
        _ => None,
    }
}

fn string_field(dict: &[(String, PdfObject)], key: &str) -> Option<Vec<u8>> {
    match PdfObject::dict_get(dict, key) {
        Some(PdfObject::String(b)) => Some(b.clone()),
        _ => None,
    }
}

/// `/EncryptMetadata` defaults to `true` when absent.
fn metadata_is_encrypted(dict: &[(String, PdfObject)]) -> bool {
    !matches!(
        PdfObject::dict_get(dict, "EncryptMetadata"),
        Some(PdfObject::Bool(false))
    )
}

fn num_le(num: u32) -> [u8; 3] {
    let b = num.to_le_bytes();
    [b[0], b[1], b[2]]
}

#[cfg(all(test, feature = "pdf"))]
mod tests {
    //! Decryption vectors verified against libqpdf 12.4.2.
    use super::*;
    use alloc::vec;

    fn hexs(b: &[u8]) -> alloc::string::String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    fn fixture(name: &str) -> Vec<u8> {
        let path = alloc::format!("testdata/{name}");
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    #[test]
    fn every_revision_the_fixture_set_covers_opens_and_yields_its_pages() {
        for name in [
            "r2_rc4_40.pdf",
            "r3_rc4_128.pdf",
            "r4_aes_128.pdf",
            "r6_aes_256.pdf",
        ] {
            let data = fixture(name);
            let doc = crate::pdf_full::PdfDocument::parse(&data)
                .unwrap_or_else(|e| panic!("{name} did not open: {e}"));
            assert!(
                doc.is_encrypted_open(),
                "{name} opened without a proved key"
            );
            let mut report = crate::pdf_full::FontReport::default();
            let page = doc
                .page_text(0, &mut report)
                .unwrap_or_else(|| panic!("{name} page 1 produced no text"));
            assert!(
                page.contains("RGX CRYPTOPROVA"),
                "{name} page 1 came back as {page:?}"
            );
        }
    }

    #[test]
    fn the_file_key_matches_the_one_the_reference_implementation_derived() {
        for (name, want) in [
            ("r2_rc4_40.pdf", "7738f364df"),
            ("r3_rc4_128.pdf", "2de86c317ea13d380d99033dd785ec6e"),
            ("r4_aes_128.pdf", "6dfde187210df970f75d67706f77e157"),
            (
                "r6_aes_256.pdf",
                "5093d43a0fcb80b0e33e2b02b019ab7dd58a9b955ae9550e604b2d794d2ed341",
            ),
        ] {
            let data = fixture(name);
            let doc = crate::pdf_full::PdfDocument::parse(&data).expect("opens");
            assert_eq!(hexs(&doc.security_key()), want, "{name}");
        }
    }

    #[test]
    fn a_file_that_needs_a_password_is_a_refusal_rather_than_a_page_of_noise() {
        let data = fixture("r4_userpw.pdf");
        let err = crate::pdf_full::PdfDocument::parse(&data)
            .err()
            .expect("a password-protected file must not open");
        assert!(
            matches!(
                err,
                crate::pdf_full::PdfError::Security("non-empty user password")
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn a_non_standard_handler_is_named_rather_than_called_encrypted() {
        let dict = vec![
            ("Filter".into(), PdfObject::Name("Adobe.PubSec".into())),
            ("V".into(), PdfObject::Int(4)),
            ("R".into(), PdfObject::Int(4)),
        ];
        assert_eq!(
            Security::new(&dict, &[]).err().expect("declined"),
            SecurityError::Unsupported("Adobe.PubSec")
        );
    }

    #[test]
    fn a_missing_encrypt_metadata_entry_means_metadata_is_encrypted() {
        assert!(metadata_is_encrypted(&[]));
        assert!(metadata_is_encrypted(&[(
            "EncryptMetadata".into(),
            PdfObject::Bool(true)
        )]));
        assert!(!metadata_is_encrypted(&[(
            "EncryptMetadata".into(),
            PdfObject::Bool(false)
        )]));
    }

    #[test]
    fn revision_three_or_less_leaves_a_string_shorter_than_the_key_in_the_clear() {
        let s = Security {
            key: vec![0u8; 16],
            method: Method::Rc4,
            revision: 3,
            key_len: 16,
        };
        let short = b"abc";
        assert_eq!(
            s.decrypt_string(1, 0, short).as_deref(),
            Some(&short[..]),
            "a string with no room for a keystream is stored unencrypted"
        );
    }
}
