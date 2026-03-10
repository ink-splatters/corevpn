//! HMAC Authentication for OpenVPN tls-auth / tls-crypt
//!
//! Provides pre-shared key authentication for the control channel,
//! protecting against DoS attacks and providing an additional layer of security.

use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

use crate::{CryptoError, Result};

type HmacSha256 = Hmac<Sha256>;
type Aes256Ctr = Ctr128BE<Aes256>;

/// HMAC authentication key for tls-auth
#[derive(ZeroizeOnDrop)]
pub struct HmacAuth {
    /// Key for outgoing packets
    tx_key: [u8; 32],
    /// Key for incoming packets
    rx_key: [u8; 32],
}

impl HmacAuth {
    /// Key size in bytes
    pub const KEY_SIZE: usize = 32;
    /// HMAC output size in bytes
    pub const HMAC_SIZE: usize = 32;

    /// Create from separate TX and RX keys
    pub fn new(tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self { tx_key, rx_key }
    }

    /// Create from a single key (same key for both directions)
    pub fn from_single_key(key: [u8; 32]) -> Self {
        Self {
            tx_key: key,
            rx_key: key,
        }
    }

    /// Create from OpenVPN ta.key format (2048-bit / 256 bytes)
    ///
    /// OpenVPN ta.key maps to the key2 struct layout:
    ///   struct key { uint8_t cipher[64]; uint8_t hmac[64]; };
    ///   struct key2 { int n; struct key keys[2]; };
    ///
    /// Layout:
    /// - Bytes   0-63:  keys[0].cipher (unused for tls-auth)
    /// - Bytes  64-127: keys[0].hmac   (HMAC key for key-direction 0)
    /// - Bytes 128-191: keys[1].cipher (unused for tls-auth)
    /// - Bytes 192-255: keys[1].hmac   (HMAC key for key-direction 1)
    ///
    /// Key direction determines which key index is used for encrypt/decrypt:
    /// - key_direction 0: encrypt with keys[0], decrypt with keys[1]
    /// - key_direction 1: encrypt with keys[1], decrypt with keys[0]
    pub fn from_ta_key(ta_key: &[u8; 256], is_server: bool, key_direction: Option<u8>) -> Result<Self> {
        let (tx_key, rx_key) = match (is_server, key_direction) {
            // Server with key-direction 0 (normal/default)
            // encrypt with keys[0].hmac, decrypt with keys[1].hmac
            (true, Some(0)) | (true, None) => {
                let mut tx = [0u8; 32];
                let mut rx = [0u8; 32];
                tx.copy_from_slice(&ta_key[64..96]);    // keys[0].hmac
                rx.copy_from_slice(&ta_key[192..224]);   // keys[1].hmac
                (tx, rx)
            }
            // Server with key-direction 1 (reversed)
            // encrypt with keys[1].hmac, decrypt with keys[0].hmac
            (true, Some(1)) => {
                let mut tx = [0u8; 32];
                let mut rx = [0u8; 32];
                tx.copy_from_slice(&ta_key[192..224]);   // keys[1].hmac
                rx.copy_from_slice(&ta_key[64..96]);     // keys[0].hmac
                (tx, rx)
            }
            // Client with key-direction 1 (normal for client)
            // encrypt with keys[1].hmac, decrypt with keys[0].hmac
            (false, Some(1)) | (false, None) => {
                let mut tx = [0u8; 32];
                let mut rx = [0u8; 32];
                tx.copy_from_slice(&ta_key[192..224]);   // keys[1].hmac
                rx.copy_from_slice(&ta_key[64..96]);     // keys[0].hmac
                (tx, rx)
            }
            // Client with key-direction 0 (reversed for client)
            // encrypt with keys[0].hmac, decrypt with keys[1].hmac
            (false, Some(0)) => {
                let mut tx = [0u8; 32];
                let mut rx = [0u8; 32];
                tx.copy_from_slice(&ta_key[64..96]);     // keys[0].hmac
                rx.copy_from_slice(&ta_key[192..224]);   // keys[1].hmac
                (tx, rx)
            }
            _ => {
                return Err(CryptoError::InvalidPem(
                    format!("Invalid key direction: is_server={}, key_direction={:?}", 
                            is_server, key_direction)
                ));
            }
        };

        Ok(Self { tx_key, rx_key })
    }

    /// Compute HMAC for an outgoing packet
    pub fn authenticate(&self, data: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.tx_key)
            .expect("HMAC key size is always valid");
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    /// Verify HMAC for an incoming packet (constant-time)
    pub fn verify(&self, data: &[u8], expected_hmac: &[u8; 32]) -> Result<()> {
        let mut mac = HmacSha256::new_from_slice(&self.rx_key)
            .expect("HMAC key size is always valid");
        mac.update(data);
        let computed = mac.finalize().into_bytes();

        if computed.ct_eq(expected_hmac).into() {
            Ok(())
        } else {
            Err(CryptoError::HmacVerificationFailed)
        }
    }

    /// Wrap a packet with HMAC (prepends HMAC to data)
    pub fn wrap(&self, data: &[u8]) -> Vec<u8> {
        let hmac = self.authenticate(data);
        let mut output = Vec::with_capacity(Self::HMAC_SIZE + data.len());
        output.extend_from_slice(&hmac);
        output.extend_from_slice(data);
        output
    }

    /// Unwrap a packet and verify HMAC
    pub fn unwrap(&self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() < Self::HMAC_SIZE {
            return Err(CryptoError::HmacVerificationFailed);
        }

        let (hmac, data) = packet.split_at(Self::HMAC_SIZE);
        let hmac: [u8; 32] = hmac.try_into().unwrap();

        self.verify(data, &hmac)?;
        Ok(data.to_vec())
    }
}

/// tls-crypt key for both HMAC and encryption
#[derive(ZeroizeOnDrop)]
pub struct TlsCryptKey {
    /// Outgoing encryption key
    tx_cipher_key: [u8; 32],
    /// Outgoing HMAC authentication key
    tx_hmac_key: [u8; 32],
    /// Incoming encryption key
    rx_cipher_key: [u8; 32],
    /// Incoming HMAC authentication key
    rx_hmac_key: [u8; 32],
}

impl TlsCryptKey {
    /// Create from raw keys
    pub fn new(cipher_key: [u8; 32], hmac_key: [u8; 32]) -> Self {
        Self {
            tx_cipher_key: cipher_key,
            tx_hmac_key: hmac_key,
            rx_cipher_key: cipher_key,
            rx_hmac_key: hmac_key,
        }
    }

    /// Create from a 512-bit (64-byte) combined key
    pub fn from_combined(key: &[u8; 64]) -> Self {
        let mut cipher_key = [0u8; 32];
        let mut hmac_key = [0u8; 32];
        cipher_key.copy_from_slice(&key[0..32]);
        hmac_key.copy_from_slice(&key[32..64]);
        Self::new(cipher_key, hmac_key)
    }

    /// Create from OpenVPN ta.key format (2048-bit / 256 bytes).
    ///
    /// tls-crypt always uses normal key direction on the server and
    /// inverse key direction on the client.
    pub fn from_ta_key(ta_key: &[u8; 256], is_server: bool) -> Result<Self> {
        let (tx_key_idx, rx_key_idx) = if is_server { (0, 1) } else { (1, 0) };
        let (tx_cipher_key, tx_hmac_key) = Self::extract_key_pair(ta_key, tx_key_idx);
        let (rx_cipher_key, rx_hmac_key) = Self::extract_key_pair(ta_key, rx_key_idx);

        Ok(Self {
            tx_cipher_key,
            tx_hmac_key,
            rx_cipher_key,
            rx_hmac_key,
        })
    }

    fn extract_key_pair(ta_key: &[u8; 256], idx: usize) -> ([u8; 32], [u8; 32]) {
        let base = idx * 128;

        let mut cipher_key = [0u8; 32];
        let mut hmac_key = [0u8; 32];
        cipher_key.copy_from_slice(&ta_key[base..base + 32]);
        hmac_key.copy_from_slice(&ta_key[base + 64..base + 96]);
        (cipher_key, hmac_key)
    }

    /// Encrypt the inner control-channel payload.
    ///
    /// `header_with_pid` is the outer OpenVPN header:
    /// `[opcode(1)] [session_id(8)] [packet_id(4)] [timestamp(4)]`.
    /// The HMAC covers the outer header and plaintext inner payload.
    pub fn encrypt_control(&self, header_with_pid: &[u8], plaintext: &[u8]) -> ([u8; 32], Vec<u8>) {
        let tag = self.authenticate(&self.tx_hmac_key, header_with_pid, plaintext);

        let mut ciphertext = plaintext.to_vec();
        let iv: [u8; 16] = tag[..16].try_into().expect("HMAC output is always 32 bytes");
        let mut cipher = Aes256Ctr::new((&self.tx_cipher_key).into(), (&iv).into());
        cipher.apply_keystream(&mut ciphertext);

        (tag, ciphertext)
    }

    /// Decrypt and verify the inner control-channel payload.
    pub fn decrypt_control(
        &self,
        header_with_pid: &[u8],
        tag: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut plaintext = ciphertext.to_vec();
        let iv: [u8; 16] = tag[..16].try_into().expect("HMAC output is always 32 bytes");
        let mut cipher = Aes256Ctr::new((&self.rx_cipher_key).into(), (&iv).into());
        cipher.apply_keystream(&mut plaintext);

        let expected = self.authenticate(&self.rx_hmac_key, header_with_pid, &plaintext);
        if !bool::from(expected.ct_eq(tag)) {
            return Err(CryptoError::HmacVerificationFailed);
        }

        Ok(plaintext)
    }

    fn authenticate(&self, key: &[u8; 32], header_with_pid: &[u8], plaintext: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(key)
            .expect("HMAC key size is always valid");
        mac.update(header_with_pid);
        mac.update(plaintext);
        mac.finalize().into_bytes().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_auth_roundtrip() {
        let key = [0x42u8; 32];
        let auth = HmacAuth::from_single_key(key);

        let data = b"test packet data";
        let wrapped = auth.wrap(data);
        let unwrapped = auth.unwrap(&wrapped).unwrap();

        assert_eq!(data.as_slice(), unwrapped.as_slice());
    }

    #[test]
    fn test_hmac_auth_tamper_detection() {
        let key = [0x42u8; 32];
        let auth = HmacAuth::from_single_key(key);

        let mut wrapped = auth.wrap(b"test data");
        wrapped[0] ^= 0xFF; // Tamper with HMAC

        assert!(auth.unwrap(&wrapped).is_err());
    }

    #[test]
    fn test_tls_crypt_roundtrip() {
        let key = TlsCryptKey::new([0x42u8; 32], [0x43u8; 32]);

        let header_with_pid = [
            0x38,
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x00, 0x00, 0x00, 0x01,
            0x65, 0xcd, 0x1a, 0x80,
        ];
        let plaintext = b"secret control channel data";
        let (tag, ciphertext) = key.encrypt_control(&header_with_pid, plaintext);
        let unwrapped = key
            .decrypt_control(&header_with_pid, &tag, &ciphertext)
            .unwrap();

        assert_eq!(plaintext.as_slice(), unwrapped.as_slice());
    }

    #[test]
    fn test_tls_crypt_tamper_detection() {
        let key = TlsCryptKey::new([0x42u8; 32], [0x43u8; 32]);

        let header_with_pid = [
            0x38,
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x00, 0x00, 0x00, 0x01,
            0x65, 0xcd, 0x1a, 0x80,
        ];
        let (tag, mut ciphertext) = key.encrypt_control(&header_with_pid, b"secret data");
        ciphertext[0] ^= 0xFF;

        assert!(key.decrypt_control(&header_with_pid, &tag, &ciphertext).is_err());
    }

    #[test]
    fn test_tls_crypt_openvpn_fixture_decrypts() {
        fn decode_hex(hex: &str) -> Vec<u8> {
            let mut out = Vec::new();
            for i in (0..hex.len()).step_by(2) {
                out.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
            }
            out
        }

        let ta_key_hex = concat!(
            "37268ea8f95d7f71f9fb8fc03770c460",
            "daf714a483d815c013ce0a537efc18f2",
            "8f4f172669d9e6a413bac6741d8ea054",
            "00f49b7fd6326470f23798c606bf53d4",
            "de63ebc64ec59d57ce5d04d5b62e68b5",
            "3ca6e5354351097fa370446c4d269f18",
            "7bb6ae54af2dc70ff7317fe2f8754b82",
            "82aad4202f9fa42c8640245d883e2c54",
            "a0c1c489a036cf3a8964d8d289c1583b",
            "9447c262b1da5fd167a5d27bd5ac5143",
            "17bc2343a31a2efc38dd920d910375f5",
            "1c2e27f3afd36c49269da079f7ce466e",
            "bb0f9ad13e9bbb4665974e6bc24b513c",
            "5700393bf4a3e7f967e2f384069ac8a8",
            "e78b18b15604993fd16515cce9c0f3e4",
            "2b4126b999005ade802797b0eeb8b9e6"
        );
        let ta_key: [u8; 256] = decode_hex(ta_key_hex).try_into().unwrap();
        let server_key = TlsCryptKey::from_ta_key(&ta_key, true).unwrap();
        let client_key = TlsCryptKey::from_ta_key(&ta_key, false).unwrap();

        let packet = [
            0x38, 0xf4, 0x19, 0xcb, 0x12, 0xd1, 0xf9, 0xe4, 0x8f,
            0x00, 0x00, 0x00, 0x01, 0x61, 0xd3, 0xf8, 0xe1,
            0x33, 0x02, 0x06, 0xf5, 0x68, 0x02, 0xbe, 0x44, 0xfb, 0xed, 0x90,
            0x50, 0x64, 0xe3, 0xdb, 0x43, 0x41, 0x6b, 0xec, 0x5e, 0x52, 0x67,
            0x19, 0x46, 0x2b, 0x7e, 0xb9, 0x0c, 0x96, 0xde, 0xfc, 0x9b, 0x05,
            0xc4, 0x48, 0x79, 0xf7,
        ];

        let mut tag = [0u8; 32];
        tag.copy_from_slice(&packet[17..49]);
        let plaintext = server_key
            .decrypt_control(&packet[..17], &tag, &packet[49..])
            .unwrap();
        let (encoded_tag, encoded_ciphertext) =
            client_key.encrypt_control(&packet[..17], &plaintext);

        assert_eq!(plaintext, vec![0, 0, 0, 0, 0]);
        assert_eq!(encoded_tag.as_slice(), &packet[17..49]);
        assert_eq!(encoded_ciphertext.as_slice(), &packet[49..]);
    }
}
