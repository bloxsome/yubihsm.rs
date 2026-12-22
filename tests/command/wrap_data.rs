use crate::{clear_test_key_slot, TEST_DOMAINS, TEST_KEY_ID, TEST_KEY_LABEL, TEST_MESSAGE};
use yubihsm::{device, object, wrap, Capability, Client};

/// 1-byte identifier, 13-byte nonce and 16-byte MAC (`YH_CCM_WRAP_OVERHEAD` in
/// Yubico's `libyubihsm`)
const WRAP_OVERHEAD: usize = 1 + 13 + 16;

fn generate_wrap_key(client: &Client, algorithm: wrap::Algorithm) {
    clear_test_key_slot(client, object::Type::WrapKey);

    client
        .generate_wrap_key(
            TEST_KEY_ID,
            TEST_KEY_LABEL.parse().unwrap(),
            TEST_DOMAINS,
            Capability::WRAP_DATA | Capability::UNWRAP_DATA,
            Capability::empty(),
            algorithm,
        )
        .unwrap_or_else(|err| panic!("error generating wrap key: {err}"));
}

/// Wrap data and unwrap it again, using each size of key
#[test]
fn wrap_data_test() {
    let client = crate::get_hsm_client();

    for algorithm in [
        wrap::Algorithm::Aes128Ccm,
        wrap::Algorithm::Aes192Ccm,
        wrap::Algorithm::Aes256Ccm,
    ] {
        generate_wrap_key(&client, algorithm);

        let message = client
            .wrap_data(TEST_KEY_ID, TEST_MESSAGE.into())
            .unwrap_or_else(|err| panic!("error wrapping data: {err}"));

        // Round trip through bytes, as when storing the message
        let bytes = message.into_vec();
        assert_eq!(bytes.len(), TEST_MESSAGE.len() + WRAP_OVERHEAD);
        let message = wrap::Message::from_vec(bytes).unwrap();

        let plaintext = client
            .unwrap_data(TEST_KEY_ID, message)
            .unwrap_or_else(|err| panic!("error unwrapping data: {err}"));

        assert_eq!(plaintext, TEST_MESSAGE);
    }
}

/// Modified messages and those from another key can't be unwrapped
#[test]
fn unwrap_invalid_data_test() {
    let client = crate::get_hsm_client();
    generate_wrap_key(&client, wrap::Algorithm::Aes256Ccm);
    let message = client.wrap_data(TEST_KEY_ID, TEST_MESSAGE.into()).unwrap();

    let mut bad_ciphertext = message.clone();
    bad_ciphertext.ciphertext[0] ^= 1;

    let mut bad_nonce = message.clone();
    bad_nonce.nonce.0[0] ^= 1;

    for bad_message in [bad_ciphertext, bad_nonce] {
        let err = client.unwrap_data(TEST_KEY_ID, bad_message).unwrap_err();
        assert!(err.device_error().is_some(), "unexpected error: {err}");
    }

    // The original is still accepted, until the key is replaced
    client.unwrap_data(TEST_KEY_ID, message.clone()).unwrap();
    generate_wrap_key(&client, wrap::Algorithm::Aes256Ccm);
    let err = client.unwrap_data(TEST_KEY_ID, message).unwrap_err();
    assert!(err.device_error().is_some(), "unexpected error: {err}");
}

/// Wrapping with a nonexistent key fails
#[test]
fn wrap_data_missing_key_test() {
    let client = crate::get_hsm_client();
    clear_test_key_slot(&client, object::Type::WrapKey);

    let err = client
        .wrap_data(TEST_KEY_ID, TEST_MESSAGE.into())
        .unwrap_err();
    assert_eq!(err.device_error(), Some(device::ErrorKind::ObjectNotFound));
}
