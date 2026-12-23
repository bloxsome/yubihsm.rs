//! Cryptographic test vectors for use in integration tests

/// AES-CCM (Counter with CBC-MAC) test vectors
mod aesccm;

/// Ed25519 digital signature test vectors
mod ed25519;

/// HMAC-SHA-256 test vectors
mod hmac;

/// SSH certificate template, from Yubico's example (see `ssh/README.md`)
pub const SSH_TEMPLATE: &[u8] = include_bytes!("ssh/template.bin");

/// CA key for the SSH example
#[allow(dead_code)]
pub const SSH_CA_KEY: &[u8] = include_bytes!("ssh/ca_key.bin");

/// Request for the SSH example: timestamp, its signature, and certificate data
#[allow(dead_code)]
pub const SSH_REQUEST: &[u8] = include_bytes!("ssh/request.bin");

/// Expected response for the SSH example
#[allow(dead_code)]
pub const SSH_SIGNATURE: &[u8] = include_bytes!("ssh/signature.bin");

pub use self::aesccm::AESCCM_TEST_VECTORS;
pub use self::ed25519::ED25519_TEST_VECTORS;
pub use self::hmac::HMAC_SHA256_TEST_VECTORS;

/// Authenticated encryption test vector (presently specialized for AES-CCM)
#[allow(dead_code)]
pub struct EncryptionTestVector {
    /// Encryption key
    pub key: &'static [u8],

    /// Nonce the given message is encrypted under
    pub nonce: &'static [u8],

    /// Length of the plaintext part of an AES-CCM packet
    pub ptlen: usize,

    /// Plaintext to be encrypted
    pub plaintext: &'static [u8],

    /// Resulting ciphertext after encryption
    pub ciphertext: &'static [u8],
}

/// Authenticated encryption test vector (presently specialized for AES-CCM)
pub struct HMACTestVector {
    /// Encryption key
    pub key: &'static [u8],

    /// Message to be authenticated
    pub msg: &'static [u8],

    /// HMAC tag
    pub tag: &'static [u8],
}

/// Signature test vector
pub struct SignatureTestVector {
    /// Secret key (i.e. seed)
    pub sk: &'static [u8],

    /// Public key in compressed Edwards-y form
    pub pk: &'static [u8],

    /// Message to be signed
    pub msg: &'static [u8],

    /// Expected signature
    pub sig: &'static [u8],
}
