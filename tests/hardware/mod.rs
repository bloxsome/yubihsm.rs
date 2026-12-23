//! Support for running the tests against a physical YubiHSM 2 without
//! disturbing what's on it.
//!
//! The tests only create objects with IDs in `TEST_IDS`, which are deleted
//! after each test. They don't start if any object already has such an ID, and
//! tests which change device settings or consume the audit log are only built
//! for MockHsm.

use crate::TEST_IDS;
use std::env;
use yubihsm::{device::SerialNumber, AuditOption, Client, Connector, Credentials};

/// Environment variable with the serial number of the device to test
const SERIAL_ENV_VAR: &str = "YUBIHSM_TEST_SERIAL";

/// Environment variable with the ID of the authentication key to use
const AUTH_KEY_ID_ENV_VAR: &str = "YUBIHSM_TEST_AUTH_KEY_ID";

/// Environment variable with the password for the authentication key
const PASSWORD_ENV_VAR: &str = "YUBIHSM_TEST_PASSWORD";

/// Timeout for each command (5 minutes): generating RSA keys can be slow
const TIMEOUT_MS: u64 = 300_000;

/// Get the serial number of the device to test
fn serial_number() -> SerialNumber {
    let serial = env::var(SERIAL_ENV_VAR).unwrap_or_else(|_| {
        panic!(
            "set {SERIAL_ENV_VAR} to the serial number of the YubiHSM 2 to test, \
             or use `--features=mockhsm`"
        )
    });

    // `yubihsm-shell` omits leading zeros, but `SerialNumber` requires them
    format!("{serial:0>10}")
        .parse()
        .unwrap_or_else(|err| panic!("{SERIAL_ENV_VAR} is not a valid serial number: {err}"))
}

/// Get the credentials to use, which are the default ones if not configured
pub fn credentials() -> Credentials {
    // GitHub Actions sets variables to an empty string if they aren't configured
    let var = |name| env::var(name).ok().filter(|value| !value.is_empty());
    let key_id = var(AUTH_KEY_ID_ENV_VAR);
    let password = var(PASSWORD_ENV_VAR);

    match (key_id, password) {
        (None, None) => Credentials::default(),
        (Some(key_id), Some(password)) => Credentials::from_password(
            key_id
                .parse()
                .unwrap_or_else(|err| panic!("{AUTH_KEY_ID_ENV_VAR} is not a valid ID: {err}")),
            password.as_bytes(),
        ),
        _ => panic!("set both {AUTH_KEY_ID_ENV_VAR} and {PASSWORD_ENV_VAR}, or neither"),
    }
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

/// Open the device, checking that it's safe to run the tests against it
pub fn open() -> Client {
    let serial = serial_number();

    let client = Client::open(connector(serial), credentials(), true)
        .unwrap_or_else(|err| panic!("error opening YubiHSM 2 #{serial}: {err}"));

    let actual_serial = client
        .device_info()
        .unwrap_or_else(|err| panic!("error getting device info: {err}"))
        .serial_number;

    assert!(
        actual_serial == serial,
        "connected to YubiHSM 2 #{actual_serial}, but {SERIAL_ENV_VAR} is #{serial}"
    );

    // If this is on, filling the log makes the device refuse further commands
    let force_audit = client
        .get_force_audit_option()
        .unwrap_or_else(|err| panic!("error getting force audit option: {err}"));

    assert!(
        force_audit == AuditOption::Off,
        "not testing a device with forced auditing, as the tests would fill its log"
    );

    let conflicts: Vec<_> = client
        .list_objects(&[])
        .unwrap_or_else(|err| panic!("error listing objects: {err}"))
        .into_iter()
        .filter(|object| TEST_IDS.contains(&object.object_id))
        .map(|object| format!("{} {}", object.object_type, object.object_id))
        .collect();

    assert!(
        conflicts.is_empty(),
        "the tests use object IDs {TEST_IDS:?}, but the device already has: {}. If an \
         interrupted test run left these behind, delete them and try again",
        conflicts.join(", ")
    );

    client
}
