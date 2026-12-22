//! Put an existing OTP AEAD key into the `YubiHSM 2`
//!
//! <https://developers.yubico.com/YubiHSM2/Commands/Put_Otp_Aead_Key.html>

use crate::{
    command::{self, Command},
    object,
    response::Response,
};
use serde::{Deserialize, Serialize};

/// Request parameters for `command::put_otp_aead_key`
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct PutOtpAeadKeyCommand {
    /// Common parameters to all put object commands
    pub params: object::put::Params,

    /// Nonce ID
    pub nonce_id: NonceId,

    /// AES key
    pub data: Vec<u8>,
}

/// Nonce ID: unlike other integers in the protocol, this is little endian
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct NonceId(pub(crate) [u8; 4]);

impl From<u32> for NonceId {
    fn from(id: u32) -> Self {
        Self(id.to_le_bytes())
    }
}

impl Command for PutOtpAeadKeyCommand {
    type ResponseType = PutOtpAeadKeyResponse;
}

/// Response from `command::put_otp_aead_key`
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct PutOtpAeadKeyResponse {
    /// ID of the key
    pub key_id: object::Id,
}

impl Response for PutOtpAeadKeyResponse {
    const COMMAND_CODE: command::Code = command::Code::PutOtpAead;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{otp, serialization::serialize, Capability, Domain};

    /// Layout per `yh_util_import_otp_aead_key` in Yubico's `libyubihsm` and
    /// `OtpAeadKey.put` in `python-yubihsm`
    #[test]
    fn wire_format() {
        let command = PutOtpAeadKeyCommand {
            params: object::put::Params {
                id: 0x1234,
                label: "otp".parse().unwrap(),
                domains: Domain::DOM1,
                capabilities: Capability::DECRYPT_OTP,
                algorithm: otp::Algorithm::Aes128.into(),
            },
            nonce_id: 0x1234_5678.into(),
            data: vec![0xAA; 16],
        };

        let mut expected = vec![0x12, 0x34];
        expected.extend_from_slice(b"otp");
        expected.extend_from_slice(&[0; 37]);
        expected.extend_from_slice(&[0x00, 0x01]);
        expected.extend_from_slice(&[0, 0, 0, 0, 0x20, 0, 0, 0]);
        expected.push(0x25);
        expected.extend_from_slice(&[0x78, 0x56, 0x34, 0x12]);
        expected.extend_from_slice(&[0xAA; 16]);

        assert_eq!(serialize(&command).unwrap(), expected);
    }
}
