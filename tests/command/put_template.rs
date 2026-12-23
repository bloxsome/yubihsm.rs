use crate::{clear_test_key_slot, TEST_DOMAINS, TEST_KEY_ID, TEST_KEY_LABEL};
use yubihsm::{device, object, ssh, template, Capability};

/// Build an SSH template, encoded as in the `ssh.c` example in Yubico's
/// `yubihsm-shell`. The timestamp public key is a placeholder.
fn ssh_template() -> ssh::Template {
    let mut bytes = vec![0x01, 0x00, 0x01, 0x09]; // timestamp key algorithm: RSA-2048
    bytes.extend_from_slice(&[0x02, 0x01, 0x00]); // timestamp public key
    bytes.extend_from_slice(&[0xC5; 256]);
    bytes.extend_from_slice(&[0x03, 0x00, 0x02, 0x00, 0x01]); // CA key allowlist
    bytes.extend_from_slice(&[0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00]); // not before
    bytes.extend_from_slice(&[0x05, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff]); // not after
    bytes.extend_from_slice(&[0x06, 0x00, 0x05]); // principals blocklist
    bytes.extend_from_slice(b"root\0");
    ssh::Template::from_bytes(bytes)
}

/// Put an SSH template and read it back
#[test]
fn ssh_template_test() {
    let client = crate::get_hsm_client();
    let template = ssh_template();

    clear_test_key_slot(&client, object::Type::Template);

    let object_id = client
        .put_template(
            TEST_KEY_ID,
            TEST_KEY_LABEL.parse().unwrap(),
            TEST_DOMAINS,
            Capability::SIGN_SSH_CERTIFICATE,
            template.clone(),
        )
        .unwrap_or_else(|err| panic!("error putting template: {err}"));

    assert_eq!(object_id, TEST_KEY_ID);

    let info = client
        .get_object_info(TEST_KEY_ID, object::Type::Template)
        .unwrap_or_else(|err| panic!("error getting object info: {err}"));

    assert_eq!(info.algorithm, template::Algorithm::Ssh.into());

    let template_data = client
        .get_template(TEST_KEY_ID)
        .unwrap_or_else(|err| panic!("error getting template: {err}"));

    assert_eq!(template_data, template.as_slice());
}

/// Getting a nonexistent template fails
#[test]
fn get_missing_template_test() {
    let client = crate::get_hsm_client();
    clear_test_key_slot(&client, object::Type::Template);

    let err = client.get_template(TEST_KEY_ID).unwrap_err();
    assert_eq!(err.device_error(), Some(device::ErrorKind::ObjectNotFound));
}
