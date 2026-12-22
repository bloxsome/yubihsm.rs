//! YubiHSM 2 setup tests: test declarative provisioning of a YubiHSM 2 from scratch

use yubihsm::{
    authentication::{self, Credentials},
    object, Capability, Domain,
};

#[cfg(feature = "setup")]
use yubihsm::{
    object::Label,
    setup::{Profile, Role},
};

const ROOT_KEY_ID: object::Id = 1;
const ROOT_KEY_LABEL: &str = "root key";

#[cfg(feature = "setup")]
#[test]
fn setup_test() {
    let root_key = authentication::Key::random();
    let root_role = Role::new(Credentials::new(ROOT_KEY_ID, root_key))
        .authentication_key_label(
            ROOT_KEY_LABEL
                .parse::<Label>()
                .expect("ROOT_KEY_LABEL to be equal to or shorter than 40 bytes"),
        )
        .capabilities(Capability::all())
        .domains(Domain::all());

    // TODO: actually test provisioning the profile
    let _profile = Profile::default().roles(vec![root_role]);
}

/// A profile which can't be provisioned must be rejected *before* the device
/// is erased. Otherwise the caller is left with a wiped HSM that anyone can
/// log in to with the default password.
#[cfg(all(feature = "setup", feature = "mockhsm"))]
#[test]
fn invalid_profile_does_not_erase_the_device() {
    use yubihsm::{opaque, setup, Client, Connector};

    const OBJECT_ID: object::Id = 100;

    let connector = Connector::mockhsm();
    let client = Client::open(connector.clone(), Credentials::default(), true).unwrap();
    client
        .put_opaque(
            OBJECT_ID,
            Default::default(),
            Domain::DOM1,
            Capability::empty(),
            opaque::Algorithm::Data,
            vec![1, 2, 3],
        )
        .unwrap();

    let profile = Profile::default().setup_auth_key_id(None);
    let result =
        setup::erase_device_and_init_with_profile(connector, Credentials::default(), profile);

    assert!(result.is_err());
    assert!(
        client.get_opaque(OBJECT_ID).is_ok(),
        "device was erased even though the profile was rejected"
    );
}
