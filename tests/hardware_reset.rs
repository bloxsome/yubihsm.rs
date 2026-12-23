//! Test factory resetting a physical YubiHSM 2.
//!
//! This is separate from the integration tests because it reboots the device,
//! which would interrupt them.

#![cfg(all(not(feature = "mockhsm"), feature = "passwords"))]

mod hardware;

use std::time::Duration;
use yubihsm::{device, object, opaque, Capability, Domain};

const OBJECT_ID: object::Id = 100;

/// Resetting erases the device and reconnects to it once it has rebooted
#[test]
fn reset_device_and_reconnect_test() {
    let mut client = hardware::open();

    let _ = client.delete_object(OBJECT_ID, object::Type::Opaque);
    client
        .put_opaque(
            OBJECT_ID,
            Default::default(),
            Domain::DOM1,
            Capability::empty(),
            opaque::Algorithm::Data,
            b"erased by the reset".as_slice(),
        )
        .unwrap_or_else(|err| panic!("error putting opaque object: {err}"));

    client
        .reset_device_and_reconnect(Duration::from_secs(30))
        .unwrap_or_else(|err| panic!("error resetting device: {err}"));

    let err = client.get_opaque(OBJECT_ID).unwrap_err();
    assert_eq!(err.device_error(), Some(device::ErrorKind::ObjectNotFound));
}
