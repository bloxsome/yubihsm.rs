use crate::{clear_test_key_slot, TEST_DOMAINS, TEST_KEY_ID, TEST_KEY_LABEL};
use yubihsm::{client, object, otp, Capability};

/// Put an OTP AEAD key of each supported size
#[test]
fn put_otp_aead_key_test() {
    let client = crate::get_hsm_client();
    let capabilities = Capability::DECRYPT_OTP | Capability::CREATE_OTP_AEAD;

    for algorithm in [
        otp::Algorithm::Aes128,
        otp::Algorithm::Aes192,
        otp::Algorithm::Aes256,
    ] {
        clear_test_key_slot(&client, object::Type::OtpAeadKey);

        let key_id = client
            .put_otp_aead_key(
                TEST_KEY_ID,
                TEST_KEY_LABEL.parse().unwrap(),
                TEST_DOMAINS,
                capabilities,
                algorithm,
                0x1234_5678,
                vec![0xAA; algorithm.key_len()],
            )
            .unwrap_or_else(|err| panic!("error putting {algorithm:?} OTP key: {err}"));

        assert_eq!(key_id, TEST_KEY_ID);

        let info = client
            .get_object_info(TEST_KEY_ID, object::Type::OtpAeadKey)
            .unwrap_or_else(|err| panic!("error getting object info: {err}"));

        assert_eq!(info.algorithm, algorithm.into());
        assert_eq!(info.capabilities, capabilities);
        assert_eq!(info.domains, TEST_DOMAINS);
        assert_eq!(info.origin, object::Origin::Imported);
        assert_eq!(&info.label.to_string(), TEST_KEY_LABEL);
    }
}

/// Keys whose size doesn't match the algorithm are rejected before sending
#[test]
fn put_otp_aead_key_wrong_length_test() {
    let client = crate::get_hsm_client();

    let err = client
        .put_otp_aead_key(
            TEST_KEY_ID,
            TEST_KEY_LABEL.parse().unwrap(),
            TEST_DOMAINS,
            Capability::DECRYPT_OTP,
            otp::Algorithm::Aes256,
            0,
            vec![0xAA; 16],
        )
        .unwrap_err();

    assert_eq!(err.kind(), &client::ErrorKind::ProtocolError);
}
