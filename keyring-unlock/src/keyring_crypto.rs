//! Secret Service DH-encrypted session transport (`dh-ietf1024-sha256-aes128-cbc-pkcs7`).
//!
//! Keeps keyring passwords and migrated secrets encrypted on the local session
//! D-Bus using the FreeDesktop Secret Service mandatory DH/AES-128-CBC scheme
//! without adding RSA, elliptic-curve or OpenSSL crate dependencies.

use anyhow::{bail, Result};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

pub const ALGORITHM: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// RFC 2409 Second Oakley Group 1024-bit MODP prime in little-endian u64 limbs.
const MODP_PRIME: [u64; 16] = [
    0xffffffffffffffff,
    0x49286651ece65381,
    0xae9f24117c4b1fe6,
    0xee386bfb5a899fa5,
    0x0bff5cb6f406b7ed,
    0xf44c42e9a637ed6b,
    0xe485b576625e7ec6,
    0x4fe1356d6d51c245,
    0x302b0a6df25f1437,
    0xef9519b3cd3a431b,
    0x514a08798e3404dd,
    0x020bbea63b139b22,
    0x29024e088a67cc74,
    0xc4c6628b80dc1cd1,
    0xc90fdaa22168c234,
    0xffffffffffffffff,
];

#[derive(Clone)]
struct Big1024([u64; 16]);

impl Zeroize for Big1024 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Big1024 {
    const ZERO: Self = Self([0; 16]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    const TWO: Self = Self([2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    const PRIME: Self = Self(MODP_PRIME);

    fn from_be_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > 128 {
            bail!("Invalid DH integer length");
        }
        let mut padded = [0u8; 128];
        padded[128 - bytes.len()..].copy_from_slice(bytes);
        let mut limbs = [0u64; 16];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 128 - 8 * (i + 1);
            *limb = u64::from_be_bytes(padded[start..start + 8].try_into().unwrap());
        }
        Ok(Self(limbs))
    }

    fn to_be_bytes_padded(&self) -> Zeroizing<[u8; 128]> {
        let mut out = Zeroizing::new([0u8; 128]);
        for (i, limb) in self.0.iter().enumerate() {
            let start = 128 - 8 * (i + 1);
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn to_be_bytes_trimmed(&self) -> Vec<u8> {
        let full = self.to_be_bytes_padded();
        let first = full.iter().position(|&b| b != 0).unwrap_or(127);
        full[first..].to_vec()
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..16).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add_assign_mod(&mut self, rhs: &Self, modulus: &Self) {
        let mut carry = 0u128;
        for i in 0..16 {
            let sum = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            self.0[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 || self.cmp_val(modulus) != std::cmp::Ordering::Less {
            self.sub_assign(modulus);
        }
    }

    fn sub_assign(&mut self, rhs: &Self) {
        let mut borrow = 0u128;
        for i in 0..16 {
            let lhs = u128::from(self.0[i]);
            let sub = u128::from(rhs.0[i]) + borrow;
            if lhs >= sub {
                self.0[i] = (lhs - sub) as u64;
                borrow = 0;
            } else {
                self.0[i] = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }
    }

    fn bit(&self, idx: usize) -> bool {
        (self.0[idx / 64] >> (idx % 64)) & 1 == 1
    }

    fn mul_mod(a: &Self, b: &Self, modulus: &Self) -> Self {
        let mut acc = Self::ZERO;
        let mut cur = a.clone();
        if cur.cmp_val(modulus) != std::cmp::Ordering::Less {
            cur.sub_assign(modulus);
        }
        for bit in 0..1024 {
            if b.bit(bit) {
                acc.add_assign_mod(&cur, modulus);
            }
            let doubled = cur.clone();
            cur.add_assign_mod(&doubled, modulus);
        }
        cur.zeroize();
        acc
    }

    fn pow_mod(base: &Self, exp: &Self, modulus: &Self) -> Self {
        let mut result = Self::ONE;
        let mut factor = base.clone();
        while factor.cmp_val(modulus) != std::cmp::Ordering::Less {
            factor.sub_assign(modulus);
        }
        for bit in 0..1024 {
            if exp.bit(bit) {
                result = Self::mul_mod(&result, &factor, modulus);
            }
            factor = Self::mul_mod(&factor, &factor, modulus);
        }
        factor.zeroize();
        result
    }
}

/// Ephemeral DH keypair for one Secret Service session.
pub struct DhKeyPair {
    private: Zeroizing<Big1024>,
    public: Vec<u8>,
}

impl DhKeyPair {
    pub fn generate() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; 128]);
        getrandom::fill(raw.as_mut()).map_err(|e| anyhow::anyhow!("random source failed: {e}"))?;
        // Ensure 2 <= private < PRIME - 1 by clearing the top byte and setting bit 1.
        raw[0] = 0;
        raw[127] |= 0x02;
        let private = Zeroizing::new(Big1024::from_be_bytes(raw.as_ref())?);
        let public = Big1024::pow_mod(&Big1024::TWO, &private, &Big1024::PRIME).to_be_bytes_trimmed();
        Ok(Self { private, public })
    }

    pub fn public_bytes(&self) -> &[u8] {
        &self.public
    }

    pub fn derive_cipher(&self, peer_public: &[u8]) -> Result<SessionCipher> {
        let peer = Big1024::from_be_bytes(peer_public)?;
        let mut p_minus_one = Big1024::PRIME;
        p_minus_one.sub_assign(&Big1024::ONE);
        if peer.cmp_val(&Big1024::TWO) == std::cmp::Ordering::Less
            || peer.cmp_val(&p_minus_one) != std::cmp::Ordering::Less
        {
            bail!("Peer DH public key is out of range");
        }
        let shared = Zeroizing::new(Big1024::pow_mod(&peer, &self.private, &Big1024::PRIME));
        let shared_bytes = shared.to_be_bytes_padded();
        let mut key = Zeroizing::new([0u8; 16]);
        Hkdf::<Sha256>::new(None, shared_bytes.as_ref())
            .expand(&[], key.as_mut())
            .map_err(|_| anyhow::anyhow!("Secret Service session HKDF failed"))?;
        Ok(SessionCipher::new(*key))
    }
}

/// AES-128-CBC + PKCS#7 session cipher.
pub struct SessionCipher {
    round_keys: Zeroizing<[[u8; 16]; 11]>,
}

impl SessionCipher {
    pub fn new(key: [u8; 16]) -> Self {
        Self { round_keys: Zeroizing::new(expand_key(key)) }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).map_err(|e| anyhow::anyhow!("random source failed: {e}"))?;
        let ct = self.encrypt_with_iv(&iv, plaintext);
        Ok((iv.to_vec(), ct))
    }

    pub fn encrypt_with_iv(&self, iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let pad_len = 16 - (plaintext.len() % 16);
        let total = plaintext.len() + pad_len;
        let mut padded = Zeroizing::new(Vec::with_capacity(total));
        padded.extend_from_slice(plaintext);
        padded.resize(total, pad_len as u8);

        let mut out = Vec::with_capacity(total);
        let mut prev = *iv;
        for chunk in padded.as_chunks::<16>().0 {
            let mut block = [0u8; 16];
            for i in 0..16 {
                block[i] = chunk[i] ^ prev[i];
            }
            let enc = encrypt_block(&block, &self.round_keys);
            out.extend_from_slice(&enc);
            prev = enc;
        }
        out
    }

    pub fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if iv.len() != 16 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
            bail!("Invalid encrypted Secret Service payload");
        }
        let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        let mut prev = [0u8; 16];
        prev.copy_from_slice(iv);
        for &block in ciphertext.as_chunks::<16>().0 {
            let mut dec = decrypt_block(&block, &self.round_keys);
            for i in 0..16 {
                dec[i] ^= prev[i];
            }
            out.extend_from_slice(&dec);
            prev = block;
        }
        // Constant-time PKCS#7 validation across the final block.
        let pad = *out.last().unwrap() as usize;
        let mut bad = u8::from(pad == 0 || pad > 16);
        let tail = &out[out.len() - 16..];
        for (i, &byte) in tail.iter().enumerate() {
            let in_pad = i >= 16usize.saturating_sub(pad);
            if in_pad {
                bad |= byte ^ (pad as u8);
            }
        }
        if bad != 0 {
            bail!("Invalid Secret Service PKCS#7 padding");
        }
        let new_len = out.len() - pad;
        out.truncate(new_len);
        Ok(out)
    }
}

// --- Pure algorithmic FIPS-197 AES-128 primitives (no static lookup tables) ---

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 in GF(2^8)
    let mut acc = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if exp & 1 != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

fn sbox(x: u8) -> u8 {
    let b = gf_inv(x);
    b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
}

fn inv_sbox(y: u8) -> u8 {
    let b = y.rotate_left(1) ^ y.rotate_left(3) ^ y.rotate_left(6) ^ 0x05;
    gf_inv(b)
}

fn expand_key(key: [u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = key;
    let mut rcon = 1u8;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut next = [0u8; 16];
        let mut tmp = [sbox(prev[13]), sbox(prev[14]), sbox(prev[15]), sbox(prev[12])];
        tmp[0] ^= rcon;
        for i in 0..4 {
            next[i] = prev[i] ^ tmp[i];
        }
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[round] = next;
        rcon = gf_mul(rcon, 2);
    }
    rk
}

fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= rk[i];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[13];
    s[5] = t[1];
    s[9] = t[5];
    s[13] = t[9];
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    s[3] = t[7];
    s[7] = t[11];
    s[11] = t[15];
    s[15] = t[3];
}

fn mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let i = col * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
        s[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
        s[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
        s[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let i = col * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
    }
}

fn encrypt_block(input: &[u8; 16], rk: &[[u8; 16]; 11]) -> [u8; 16] {
    let mut s = *input;
    add_round_key(&mut s, &rk[0]);
    for round_key in &rk[1..10] {
        for b in &mut s {
            *b = sbox(*b);
        }
        shift_rows(&mut s);
        mix_columns(&mut s);
        add_round_key(&mut s, round_key);
    }
    for b in &mut s {
        *b = sbox(*b);
    }
    shift_rows(&mut s);
    add_round_key(&mut s, &rk[10]);
    s
}

fn decrypt_block(input: &[u8; 16], rk: &[[u8; 16]; 11]) -> [u8; 16] {
    let mut s = *input;
    add_round_key(&mut s, &rk[10]);
    for round_key in rk[1..10].iter().rev() {
        inv_shift_rows(&mut s);
        for b in &mut s {
            *b = inv_sbox(*b);
        }
        add_round_key(&mut s, round_key);
        inv_mix_columns(&mut s);
    }
    inv_shift_rows(&mut s);
    for b in &mut s {
        *b = inv_sbox(*b);
    }
    add_round_key(&mut s, &rk[0]);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_fips197_test_vector() {
        let key = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
        let pt = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let expected = [0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a];
        let rk = expand_key(key);
        let ct = encrypt_block(&pt, &rk);
        assert_eq!(ct, expected);
        assert_eq!(decrypt_block(&ct, &rk), pt);

        // Cross-checked against `openssl enc -aes-128-cbc`.
        let iv = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f];
        let cipher = SessionCipher::new(key);
        let cbc_ct = cipher.encrypt_with_iv(&iv, b"synthetic master password");
        let expected_cbc = [
            0xf6, 0xfa, 0x1c, 0x30, 0x58, 0x55, 0x0b, 0x95, 0x37, 0xf4, 0x65, 0xa8, 0x6e, 0x7d, 0x4b, 0xcc, 0x49, 0xec,
            0x97, 0x58, 0xda, 0x5a, 0x00, 0xa3, 0x3e, 0x93, 0xfe, 0x33, 0x1f, 0x22, 0x9f, 0xd7,
        ];
        assert_eq!(cbc_ct.as_slice(), &expected_cbc);
        assert_eq!(cipher.decrypt(&iv, &cbc_ct).unwrap().as_slice(), b"synthetic master password");
    }

    #[test]
    fn dh_key_exchange_and_cbc_roundtrip() {
        let client = DhKeyPair::generate().unwrap();
        let server = DhKeyPair::generate().unwrap();
        let c_cipher = client.derive_cipher(server.public_bytes()).unwrap();
        let s_cipher = server.derive_cipher(client.public_bytes()).unwrap();

        for msg in [b"".as_slice(), b"a", b"16-byte-message!", b"synthetic master password for keyring"] {
            let (iv, ct) = c_cipher.encrypt(msg).unwrap();
            assert_eq!(iv.len(), 16);
            assert_eq!(ct.len() % 16, 0);
            if !msg.is_empty() {
                assert_ne!(ct.as_slice(), msg);
            }
            assert_eq!(s_cipher.decrypt(&iv, &ct).unwrap().as_slice(), msg);
        }

        // Tampered padding or invalid peer public keys are rejected.
        let (iv, mut ct) = c_cipher.encrypt(b"secret").unwrap();
        *ct.last_mut().unwrap() ^= 1;
        assert!(s_cipher.decrypt(&iv, &ct).is_err());
        assert!(client.derive_cipher(&[0]).is_err());
        assert!(client.derive_cipher(&[1]).is_err());
        assert!(client.derive_cipher(&[]).is_err());
    }
}
