use crate::{generate_asymmetric_key, put_asymmetric_key, TEST_KEY_ID};
use yubihsm::{asymmetric, device, ecdh, Capability};

/// ECDH test vector
struct Vector {
    algorithm: asymmetric::Algorithm,
    secret_key: &'static str,
    peer_public_key: &'static str,
    shared_x: &'static str,
}

/// Vectors generated with OpenSSL (`openssl pkeyutl -derive`)
const VECTORS: &[Vector] = &[
    Vector {
        algorithm: asymmetric::Algorithm::EcP256,
        secret_key: "11ffaa5d3890638eebaf01dfcc5b163335bcb5dd3de508bab478a83569d7a193",
        peer_public_key: "040990c3363c78cf9df77620fa5a4047f4d87693fa7edc1086a1d6e005ebf2c4bb36dd716c2ff0599f47e65e4a7732d8e63977f87ee25359219ad1cbb14a28b691",
        shared_x: "225c85e3fae9782eea9729c43c93f588367f3bf4383c25fd86cb905933944b21",
    },
    Vector {
        algorithm: asymmetric::Algorithm::EcP384,
        secret_key: "75ca3e3ec8cb7716e9c8a715474dcbbb6b5d0b363e33ed48ed5c888358a1d97388448e3c491c442fc11d4ce0cb344d8a",
        peer_public_key: "0490e53002a5e130085349618b16af4059db12e4fc55f707534553cc5abfda28dc690e5349fdbff819f94d490c716541de99ae1855a7dd3f22502b6bbeba4b8865b68df1a71a6343fc7a3182920a24a559e75601aee056590884dda50f6debba3a",
        shared_x: "2788aab44b42bc0307f63c4f84e4e3c2b0fdd68952ce064790366dd444dd1f46eaf08cf816b71505c5f07aea6bd5cee5",
    },
    Vector {
        algorithm: asymmetric::Algorithm::EcP521,
        secret_key: "014ea29f9ae56f7a2fc2a764e71bc27911853e29dfa030cbbd00e0c4e5a6a099b2ba17809552ddaf05a314507c849c0ae80e49fd15b02d7c4763f7d727f8d13ab25f",
        peer_public_key: "04004259d30f4616ff9af881e8d0b0765725db5788cea92ab790510e1b764690f31c00d7b42988318adcbf149d3d742659773c154e59b09560747ac9814f51c71666fe018edbf083c79bb0032f60f75b14497976633eb7834daaf01845afb6c4fcc49c05b66e2fa2cc86ac464b8dc2be1b76dbba9ef587e3da3dc45ba10d4a420a09a2bbb6",
        shared_x: "00be8f8e4661bbc2d13dcdb2f7c4358236016c105ce4f564557f2169fa90c1336d72e6e0650da60ae77b6504d9a4d5efdb182c8018732138dc99910a72eb880f7fc3",
    },
    Vector {
        algorithm: asymmetric::Algorithm::EcK256,
        secret_key: "066734ee669e7cde77767f9dbe23251e67c593036bbcb81f75044defb31570d2",
        peer_public_key: "0428de601b0791a081ec4196b10628efaa5a4db4d19c97eccac3c117f61cb9d935b7806dd12443eafb86dc7747bb6dbda12d169d9e7df3757ae4e2d494c31675b5",
        shared_x: "6abfa23efe7d1e13f892fd65e5603d538c3518973c4475279971c50e6c8da52d",
    },
];

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn peer_public_key(vector: &Vector) -> ecdh::UncompressedPoint {
    ecdh::UncompressedPoint::from_bytes(decode(vector.peer_public_key)).unwrap()
}

/// Derive shared secrets, comparing them with OpenSSL's
#[test]
fn derive_ecdh_test() {
    let client = crate::get_hsm_client();

    for vector in VECTORS {
        put_asymmetric_key(
            &client,
            vector.algorithm,
            Capability::DERIVE_ECDH,
            decode(vector.secret_key),
        );

        let shared_secret = client
            .derive_ecdh(TEST_KEY_ID, peer_public_key(vector))
            .unwrap_or_else(|err| panic!("{:?}: error deriving: {err}", vector.algorithm));

        assert_eq!(
            shared_secret.as_slice(),
            decode(vector.shared_x),
            "{:?}",
            vector.algorithm
        );
    }
}

/// Points which aren't on the key's curve are rejected
#[test]
fn derive_ecdh_invalid_point_test() {
    let client = crate::get_hsm_client();
    generate_asymmetric_key(
        &client,
        asymmetric::Algorithm::EcP256,
        Capability::DERIVE_ECDH,
    );

    let mut off_curve = decode(VECTORS[0].peer_public_key);
    *off_curve.last_mut().unwrap() ^= 1;

    for point in [off_curve, decode(VECTORS[1].peer_public_key)] {
        let point = ecdh::UncompressedPoint::from_bytes(point).unwrap();
        let err = client.derive_ecdh(TEST_KEY_ID, point).unwrap_err();
        assert!(err.device_error().is_some(), "unexpected error: {err}");
    }
}

/// Deriving with a nonexistent key fails
#[test]
fn derive_ecdh_missing_key_test() {
    let client = crate::get_hsm_client();
    crate::clear_test_key_slot(&client, yubihsm::object::Type::AsymmetricKey);

    let err = client
        .derive_ecdh(TEST_KEY_ID, peer_public_key(&VECTORS[0]))
        .unwrap_err();

    assert_eq!(err.device_error(), Some(device::ErrorKind::ObjectNotFound));
}
