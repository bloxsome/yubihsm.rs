use crate::{
    test_vectors::{SSH_CA_KEY, SSH_REQUEST, SSH_SIGNATURE, SSH_TEMPLATE},
    TEST_DOMAINS, TEST_KEY_ID, TEST_KEY_LABEL,
};
use yubihsm::{asymmetric, object, rsa, ssh, Capability};

/// ID of the CA key, which must be in the template's allowlist
const CA_KEY_ID: object::Id = 5;

/// Sign the certificate in Yubico's example, comparing the result with theirs.
/// MockHsm doesn't implement this command.
#[test]
fn sign_ssh_certificate_test() {
    let client = crate::get_hsm_client();
    let capabilities = Capability::SIGN_SSH_CERTIFICATE;

    let _ = client.delete_object(CA_KEY_ID, object::Type::AsymmetricKey);
    client
        .put_asymmetric_key(
            CA_KEY_ID,
            TEST_KEY_LABEL.parse().unwrap(),
            TEST_DOMAINS,
            capabilities,
            asymmetric::Algorithm::Rsa2048,
            SSH_CA_KEY,
        )
        .unwrap_or_else(|err| panic!("error putting CA key: {err}"));

    crate::clear_test_key_slot(&client, object::Type::Template);
    client
        .put_template(
            TEST_KEY_ID,
            TEST_KEY_LABEL.parse().unwrap(),
            TEST_DOMAINS,
            capabilities,
            ssh::Template::from_bytes(SSH_TEMPLATE),
        )
        .unwrap_or_else(|err| panic!("error putting template: {err}"));

    let (timestamp, signed_request) = SSH_REQUEST.split_at(4);
    let (signature, request) = signed_request.split_at(256);

    let certificate = client
        .sign_ssh_certificate(
            CA_KEY_ID,
            TEST_KEY_ID,
            rsa::Algorithm::Pkcs1(rsa::pkcs1::Algorithm::Sha1),
            u32::from_be_bytes(timestamp.try_into().unwrap()),
            signature.try_into().unwrap(),
            request.into(),
        )
        .unwrap_or_else(|err| panic!("error signing certificate: {err}"));

    assert_eq!(certificate.as_slice(), SSH_SIGNATURE);
}
