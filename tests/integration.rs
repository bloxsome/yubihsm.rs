//! Integration tests (using live YubiHSM 2 or MockHsm)

use once_cell::sync::Lazy;
use std::sync::{Mutex, MutexGuard, PoisonError};
use yubihsm::{asymmetric, device, object, Capability, Client, Connector, Domain};

/// Support for testing physical devices
#[cfg(not(feature = "mockhsm"))]
mod hardware;

/// Integration tests for individual YubiHSM 2 commands
mod command;

/// ECDSA tests
mod ecdsa;

/// Ed25519 tests
mod ed25519;

/// ECDSA tests
mod symmetric;

/// Rsa tests
#[cfg(feature = "rsa")]
mod rsa;

/// Session lifecycle tests
mod session;

/// Cryptographic test vectors taken from standards documents
mod test_vectors;

/// Key ID to use for testing keygen/signing
const TEST_KEY_ID: object::Id = 100;

/// Key ID to use as a keywrapping subject
const TEST_EXPORTED_KEY_ID: object::Id = 101;

/// Label to use for the test key
const TEST_KEY_LABEL: &str = "yubihsm.rs test key";

/// Label for the default auth key
const DEFAULT_AUTHENTICATION_KEY_LABEL: &str = "DEFAULT AUTHKEY CHANGE THIS ASAP";

/// Label to use for the exported test
const TEST_EXPORTED_KEY_LABEL: &str = "yubihsm.rs exported test key";

/// Domain to use for all tests
const TEST_DOMAINS: Domain = Domain::DOM1;

/// Message to sign when performing tests
const TEST_MESSAGE: &[u8] = b"The YubiHSM 2 is a simple, affordable, and secure HSM solution";

/// Size of a NIST P-256 public key
pub const EC_P256_PUBLIC_KEY_SIZE: usize = 64;

#[cfg(feature = "mockhsm")]
static HSM_CLIENT: Lazy<Mutex<Client>> = Lazy::new(|| {
    Mutex::new(Client::open(create_mockhsm_connector(), Default::default(), true).unwrap())
});

#[cfg(not(feature = "mockhsm"))]
static HSM_CLIENT: Lazy<Mutex<Client>> = Lazy::new(|| {
    let client = hardware::open();
    hardware::delete_all_objects(&client);
    Mutex::new(client)
});

/// Get the `yubihsm::Client` to run the test suite against: a MockHsm if the
/// `mockhsm` feature is enabled, or otherwise a physical device
pub fn get_hsm_client() -> MutexGuard<'static, Client> {
    // A failed test poisons the mutex. Don't let that fail the others.
    HSM_CLIENT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Get a `yubihsm::Connector`, for tests which open their own sessions.
///
/// This is a new MockHsm if the `mockhsm` feature is enabled. There's only one
/// physical device though, so the tests must also hold the returned guard to
/// prevent others from using it.
pub fn get_hsm_connector() -> (MutexGuard<'static, Client>, Connector) {
    let client = get_hsm_client();

    #[cfg(feature = "mockhsm")]
    let connector = create_mockhsm_connector();

    #[cfg(not(feature = "mockhsm"))]
    let connector = client.connector().clone();

    (client, connector)
}

/// Create a mock HSM for testing in situations where a hardware device is
/// unavailable/impractical (e.g. CI)
#[cfg(feature = "mockhsm")]
pub fn create_mockhsm_connector() -> Connector {
    Connector::mockhsm()
}

/// Delete the key in the test key slot (if it exists, otherwise do nothing)
pub fn clear_test_key_slot(client: &Client, object_type: object::Type) {
    println!("clearing test key slot: {object_type:?} {TEST_KEY_ID}");

    // Delete the key in TEST_KEY_ID slot it exists (we use it for testing)
    if let Err(e) = client.delete_object(TEST_KEY_ID, object_type) {
        // Ignore errors for nonexistent objects. We're here to make sure the
        // slot is clear, so it's irrelevant if there was no obj to begin with
        if e.device_error() != Some(device::ErrorKind::ObjectNotFound) {
            panic!("error clearing test key: {e}");
        }
    }

    // Ensure the object does not exist
    match client.get_object_info(TEST_KEY_ID, object_type) {
        Ok(obj) => panic!("expected test key to be deleted! {obj:?}"),
        Err(e) => {
            if e.device_error() != Some(device::ErrorKind::ObjectNotFound) {
                panic!("error ensuring test key slot is clear: {e}");
            }
        }
    }
}

/// Create a public key for use in a test
pub fn generate_asymmetric_key(
    client: &Client,
    algorithm: asymmetric::Algorithm,
    capabilities: Capability,
) {
    clear_test_key_slot(client, object::Type::AsymmetricKey);

    match client.generate_asymmetric_key(
        TEST_KEY_ID,
        TEST_KEY_LABEL
            .parse()
            .expect("TEST_KEY_LABEL to be shorter than or equal to 40 bytes"),
        TEST_DOMAINS,
        capabilities,
        algorithm,
    ) {
        Ok(key_id) => assert_eq!(key_id, TEST_KEY_ID),
        Err(e) => panic!("error generating asymmetric key: {e}"),
    }
}

/// Put an asymmetric private key into the HSM
pub fn put_asymmetric_key<T: Into<Vec<u8>>>(
    client: &Client,
    algorithm: asymmetric::Algorithm,
    capabilities: Capability,
    data: T,
) {
    clear_test_key_slot(client, object::Type::AsymmetricKey);

    let key_id = client
        .put_asymmetric_key(
            TEST_KEY_ID,
            TEST_KEY_LABEL
                .parse()
                .expect("TEST_KEY_LABEL to be shorter than or equal to 40 bytes"),
            TEST_DOMAINS,
            capabilities,
            algorithm,
            data,
        )
        .unwrap_or_else(|err| panic!("error putting asymmetric key: {err}"));

    assert_eq!(key_id, TEST_KEY_ID);
}
