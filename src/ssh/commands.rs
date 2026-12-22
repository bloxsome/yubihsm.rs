//! Secure Shell (SSH) Certificate Authority Commands
//!
//! **WARNING**: This functionality has not been tested and has not yet been
//! confirmed to actually work! USE AT YOUR OWN RISK!
//!
//! You will need to enable the `untested` cargo feature to use it.

use crate::{
    algorithm::Algorithm,
    command::{self, Command},
    object,
    response::Response,
    ssh,
};
use serde::{Deserialize, Serialize};

/// Request parameters for `command::sign_ssh_certificate`
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct SignSshCertificateCommand {
    /// Object ID of the asymmetric key to perform the signature with
    pub key_id: object::Id,

    /// Object ID of the SSH certificate template
    pub template_id: object::Id,

    /// Algorithm
    pub algorithm: Algorithm,

    /// Timestamp
    pub timestamp: u32,

    /// 256-byte RSA signature made with the template's timestamp key,
    /// followed by the certificate data to be signed
    pub signed_request: Vec<u8>,
}

impl Command for SignSshCertificateCommand {
    type ResponseType = SignSshCertificateResponse;
}

/// Signed SSH certificates
#[derive(Serialize, Deserialize, Debug)]
pub struct SignSshCertificateResponse(ssh::Certificate);

impl Response for SignSshCertificateResponse {
    const COMMAND_CODE: command::Code = command::Code::SignSshCertificate;
}

impl From<SignSshCertificateResponse> for ssh::Certificate {
    fn from(response: SignSshCertificateResponse) -> ssh::Certificate {
        response.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        rsa,
        serialization::{deserialize, serialize},
    };

    /// Layout per `yh_util_sign_ssh_certificate` and the `ssh_req.dat` example
    /// in Yubico's `yubihsm-shell`
    #[test]
    fn wire_format() {
        let mut signed_request = vec![0xAA; 256];
        signed_request.extend_from_slice(b"request");

        let command = SignSshCertificateCommand {
            key_id: 5,
            template_id: 10,
            algorithm: rsa::Algorithm::Pkcs1(rsa::pkcs1::Algorithm::Sha1).into(),
            timestamp: 0x5b2a_7120,
            signed_request: signed_request.clone(),
        };

        let mut expected = vec![0x00, 0x05, 0x00, 0x0a, 0x01, 0x5b, 0x2a, 0x71, 0x20];
        expected.extend_from_slice(&signed_request);

        assert_eq!(serialize(&command).unwrap(), expected);
    }

    #[test]
    fn response_is_unprefixed_bytes() {
        let response: SignSshCertificateResponse = deserialize(b"signature").unwrap();
        assert_eq!(ssh::Certificate::from(response).as_slice(), b"signature");
    }
}
