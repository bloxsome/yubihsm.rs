//! Support for running the tests against a physical YubiHSM 2.
//!
//! The tests erase the device they run against, so they only run if its serial
//! number is given in the `YUBIHSM_TEST_SERIAL` environment variable, and
//! only against the device which has that serial number.

use std::env;
use yubihsm::{authentication, device::SerialNumber, object, Client, Connector};

/// Environment variable with the serial number of the device to erase and test
const SERIAL_ENV_VAR: &str = "YUBIHSM_TEST_SERIAL";

/// Timeout for each command (5 minutes): generating RSA keys can be slow
const TIMEOUT_MS: u64 = 300_000;

/// Object ID of the built-in attestation key and certificate
const BUILT_IN_OBJECT_ID: object::Id = 0;

/// Get the serial number of the device to test
fn serial_number() -> SerialNumber {
    let serial = env::var(SERIAL_ENV_VAR).unwrap_or_else(|_| {
        panic!(
            "these tests ERASE a physical YubiHSM 2: set {SERIAL_ENV_VAR} to the serial \
             number of a device which holds nothing you need, or use `--features=mockhsm`"
        )
    });

    // `yubihsm-shell` omits leading zeros, but `SerialNumber` requires them
    format!("{serial:0>10}")
        .parse()
        .unwrap_or_else(|err| panic!("{SERIAL_ENV_VAR} is not a valid serial number: {err}"))
}

/// Connect to the device via USB, or otherwise via `yubihsm-connector`
#[allow(unreachable_code)]
fn connector(_serial: SerialNumber) -> Connector {
    #[cfg(feature = "usb")]
    return Connector::usb(&yubihsm::UsbConfig {
        serial: Some(_serial),
        timeout_ms: TIMEOUT_MS,
    });

    #[cfg(feature = "http")]
    return Connector::http(&yubihsm::HttpConfig {
        timeout_ms: TIMEOUT_MS,
        ..Default::default()
    });

    panic!("enable one of these cargo features to run the tests: http, usb, mockhsm");
}

/// Open the device with the default credentials, making sure that it's the one
/// which was chosen to be erased
pub fn open() -> Client {
    let serial = serial_number();

    let client = Client::open(connector(serial), Default::default(), true).unwrap_or_else(|err| {
        panic!(
            "error opening YubiHSM 2 #{serial} with the default credentials \
             (is it in its factory state?): {err}"
        )
    });

    let actual_serial = client
        .device_info()
        .unwrap_or_else(|err| panic!("error getting device info: {err}"))
        .serial_number;

    assert!(
        actual_serial == serial,
        "connected to YubiHSM 2 #{actual_serial}, but {SERIAL_ENV_VAR} is #{serial}"
    );

    client
}

/// Delete everything except the default authentication key and built-in
/// objects, e.g. what's left from a previous run
#[allow(dead_code)]
pub fn delete_all_objects(client: &Client) {
    let objects = client
        .list_objects(&[])
        .unwrap_or_else(|err| panic!("error listing objects: {err}"));

    for object in objects {
        let is_default_auth_key = object.object_id == authentication::DEFAULT_AUTHENTICATION_KEY_ID
            && object.object_type == object::Type::AuthenticationKey;

        if is_default_auth_key || object.object_id == BUILT_IN_OBJECT_ID {
            continue;
        }

        client
            .delete_object(object.object_id, object.object_type)
            .unwrap_or_else(|err| panic!("error deleting {object:?}: {err}"));
    }
}
