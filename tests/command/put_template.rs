use crate::{
    clear_test_key_slot, test_vectors::SSH_TEMPLATE, TEST_DOMAINS, TEST_KEY_ID, TEST_KEY_LABEL,
};
use yubihsm::{device, object, ssh, template, Capability};

/// Put an SSH template and read it back
#[test]
fn ssh_template_test() {
    let client = crate::get_hsm_client();
    let template = ssh::Template::from_bytes(SSH_TEMPLATE);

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
