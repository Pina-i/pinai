use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use domain::identity::ActorUri;
use domain::messaging::{
    AttachmentView, ConversationKind, DeliveryStatus, Message, MessageEvent, MlsCiphertext,
};
use domain::{AttachmentId, ConversationId, MessageId};
use hpke_rs::HpkePrivateKey;
use sha2::Sha256;
use time::OffsetDateTime;

use super::*;

fn uuid(s: &str) -> Uuid {
    Uuid::parse_str(s).unwrap()
}

/// RFC 9180 § 7.1.3 `DeriveKeyPair` for X25519: the private key, as the RFC writes it.
fn derived_private_key(ikm: &[u8]) -> Vec<u8> {
    let suite_id = b"KEM\x00\x20";
    let labeled_ikm = [b"HPKE-v1".as_slice(), suite_id, b"dkp_prk", ikm].concat();
    let prk = hkdf::Hkdf::<Sha256>::new(Some(&[]), &labeled_ikm);
    let labeled_info = [b"\x00\x20".as_slice(), b"HPKE-v1", suite_id, b"sk"].concat();
    let mut sk = vec![0; 32];
    prk.expand(&labeled_info, &mut sk).unwrap();
    sk
}

fn fixture_device() -> DeviceId {
    DeviceId::from(uuid("0b5c5e3e-8a3f-4b1e-9c56-2f1d7a8e4c10"))
}

fn fixture_event() -> MessageEvent {
    MessageEvent {
        message: Message {
            id: MessageId::from(uuid("6f1c2b7a-3d4e-4f50-8a61-72b3c4d5e6f7")),
            conversation: ConversationId::from(uuid("1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d")),
            sender: ActorUri::parse("https://idp.bob.test/users/bob_k2m9x").unwrap(),
            ciphertext: MlsCiphertext::parse((0..64).collect()).unwrap(),
            activity_uri: "https://idp.bob.test/users/bob_k2m9x/activities/6f1c2b7a-3d4e-4f50-8a61-72b3c4d5e6f7".into(),
            delivery: DeliveryStatus::Delivered,
            created_at: OffsetDateTime::from_unix_timestamp(1_796_378_400).unwrap(),
            edited_at: None,
            reply_to: Some(MessageId::from(uuid("5e0b1a69-2c3d-4e4f-9a50-61a2b3c4d5e6"))),
            attachments: vec![AttachmentView {
                id: AttachmentId::from(uuid("7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d")),
                mime_type: "image/webp".into(),
                byte_size: 48_213,
                original_filename: "IMG_0042.webp".into(),
            }],
        },
        kind: ConversationKind::Group,
        sender_address: "bob_k2m9x@idp.bob.test".into(),
        sender_display_name: Some("Bob".into()),
        client_id: None,
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn open(sk: &[u8], enc: &[u8], ciphertext: &[u8], info: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    suite()
        .open(
            enc,
            &HpkePrivateKey::new(sk.to_vec()),
            info,
            aad,
            ciphertext,
            None,
            None,
            None,
        )
        .ok()
}

/// RFC 9180 Appendix A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode.
#[test]
fn the_suite_derives_and_opens_as_the_rfc_9180_vector_says() {
    let ikm_r = hex("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037");
    let sk_r = hex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
    let pk_r = hex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let ikm_e = hex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
    let enc = hex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
    let info = hex("4f6465206f6e2061204772656369616e2055726e");
    let aad = hex("436f756e742d30");
    let ct = hex(
        "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
    );
    let pt = hex("4265617574792069732074727574682c20747275746820626561757479");

    let recipient = suite().derive_key_pair(&ikm_r).unwrap();
    let ephemeral = suite().derive_key_pair(&ikm_e).unwrap();

    assert_eq!(recipient.public_key().as_slice(), pk_r.as_slice());
    assert!(*recipient.private_key() == HpkePrivateKey::new(sk_r.clone()));
    assert_eq!(derived_private_key(&ikm_r), sk_r);
    assert_eq!(ephemeral.public_key().as_slice(), enc.as_slice());
    assert_eq!(open(&sk_r, &enc, &ct, &info, &aad), Some(pt));
}

#[test]
fn a_sealed_message_opens_with_its_devices_key_only() {
    let recipient = suite().derive_key_pair(&[3; 32]).unwrap();
    let sk = derived_private_key(&[3; 32]);
    let key = HpkePublicKey::parse(recipient.public_key().as_slice()).unwrap();
    let (device, another) = (DeviceId::generate(), DeviceId::generate());
    let message = PushedMessage::Ids {
        conversation: ConversationId::generate(),
        message: MessageId::generate(),
    };

    let sealed = HpkePushSealer.seal(&key, device, message).unwrap();

    let bytes = B64.decode(sealed.as_str()).unwrap();
    let (enc, ciphertext) = bytes.split_at(32);
    let opened = open(
        &sk,
        enc,
        ciphertext,
        PUSH_MESSAGE_INFO,
        &push_message_aad(device),
    );
    assert_eq!(opened, Some(plaintext(message).unwrap()));
    for (info, aad) in [
        (PUSH_MESSAGE_INFO, push_message_aad(another)),
        (
            b"pinai/history-key-share/v1".as_slice(),
            push_message_aad(device),
        ),
    ] {
        assert_eq!(open(&sk, enc, ciphertext, info, &aad), None);
    }
}

#[test]
fn the_client_fixture_opens_to_the_messages_the_sealer_writes() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/push-message-seal.json"
    )))
    .unwrap();
    let bytes = |field: &serde_json::Value| B64.decode(field.as_str().unwrap()).unwrap();
    let (ikm, sk, pk) = (
        bytes(&fixture["ikm"]),
        bytes(&fixture["private_key"]),
        bytes(&fixture["public_key"]),
    );
    let device = fixture_device();
    let event = fixture_event();
    let whole = PushedMessage::Whole {
        event: &event,
        group_name: Some("Hikers"),
    };

    assert_eq!(derived_private_key(&ikm), sk);
    assert_eq!(
        suite()
            .derive_key_pair(&ikm)
            .unwrap()
            .public_key()
            .as_slice(),
        pk.as_slice()
    );
    assert_eq!(fixture["device_id"], device.to_string());
    assert_eq!(fixture["info"], "pinai/push-message/v1");
    assert_eq!(
        fixture["aad"],
        "PINAI-PUSH-MESSAGE-v1\n0b5c5e3e-8a3f-4b1e-9c56-2f1d7a8e4c10"
    );
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for (case, message) in cases.iter().zip([whole, whole.ids()]) {
        let (enc, ciphertext) = (bytes(&case["enc"]), bytes(&case["ciphertext"]));
        let opened = open(
            &sk,
            &enc,
            &ciphertext,
            PUSH_MESSAGE_INFO,
            &push_message_aad(device),
        )
        .unwrap();

        assert_eq!(
            case["sealed"].as_str(),
            Some(SealedPush::of(&enc, &ciphertext).as_str())
        );
        assert_eq!(case["plaintext"].as_str().unwrap().as_bytes(), opened);
        assert_eq!(opened, plaintext(message).unwrap(), "{}", case["name"]);
    }
}
