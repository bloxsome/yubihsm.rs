//! Integration tests for YubiHSM 2 commands

pub mod blink_device;
pub mod change_authentication_key;
#[cfg(feature = "rsa")]
pub mod decrypt_oaep;
pub mod delete_object;
#[cfg(feature = "untested")]
pub mod derive_ecdh;
pub mod device_info;
pub mod export_wrapped;
pub mod generate_asymmetric_key;
pub mod generate_hmac_key;
pub mod generate_wrap_key;
pub mod get_log_entries;
#[cfg(feature = "mockhsm")] // expects the default authentication key
pub mod get_object_info;
pub mod get_option;
pub mod get_pseudo_random;
pub mod get_storage_info;
pub mod list_objects;
pub mod put_asymmetric_key;
pub mod put_authentication_key;
pub mod put_opaque;
pub mod put_otp_aead_key;
pub mod put_template;
#[cfg(feature = "mockhsm")] // erases the device
pub mod reset_device;
#[cfg(feature = "mockhsm")] // consumes the audit log
pub mod set_log_index;
#[cfg(feature = "mockhsm")] // changes device settings
pub mod set_option;
pub mod sign_attestation_certificate;
#[cfg(not(feature = "mockhsm"))]
pub mod sign_ecdsa;
pub mod sign_eddsa;
#[cfg(all(feature = "untested", not(feature = "mockhsm")))]
pub mod sign_ssh_certificate;
pub mod verify_hmac;
pub mod wrap_data;
