//! A message sealed for one phone: HPKE base mode for the device's own key, the suite its key
//! shares use — identity-provider/specs/push.md § 6.5.

use domain::DeviceId;
use domain::e2ee::{
    HpkePublicKey, PUSH_MESSAGE_INFO, PushSealer, PushedMessage, SealedPush, push_message_aad,
};
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::rustcrypto::HpkeRustCrypto;
use hpke_rs::{Hpke, Mode};
use serde::Serialize;
use uuid::Uuid;

use crate::realtime::{DmPayload, dm_payload};

/// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, as the clients' openmls seals with.
fn suite() -> Hpke<HpkeRustCrypto> {
    Hpke::new(
        Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes128Gcm,
    )
}

pub struct HpkePushSealer;

impl PushSealer for HpkePushSealer {
    fn seal(
        &self,
        to: &HpkePublicKey,
        device: DeviceId,
        message: PushedMessage<'_>,
    ) -> anyhow::Result<SealedPush> {
        let plaintext = plaintext(message)?;
        let (enc, ciphertext) = suite()
            .seal(
                &hpke_rs::HpkePublicKey::new(to.as_bytes().to_vec()),
                PUSH_MESSAGE_INFO,
                &push_message_aad(device),
                &plaintext,
                None,
                None,
                None,
            )
            .map_err(|e| anyhow::anyhow!("seal a message for a phone: {e:?}"))?;
        Ok(SealedPush::of(&enc, &ciphertext))
    }
}

/// What is sealed, as JSON: the message as `new_dm` carries it, or its ids only.
#[derive(Serialize)]
#[serde(tag = "kind")]
enum Plaintext<'a> {
    #[serde(rename = "message")]
    Whole {
        message: Box<DmPayload>,
        sender_actor_uri: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_name: Option<&'a str>,
    },
    #[serde(rename = "message-ref")]
    Ids {
        conversation_id: Uuid,
        message_id: Uuid,
    },
}

fn plaintext(message: PushedMessage<'_>) -> anyhow::Result<Vec<u8>> {
    let plaintext = match message {
        PushedMessage::Whole { event, group_name } => Plaintext::Whole {
            message: Box::new(dm_payload(event)),
            sender_actor_uri: event.message.sender.as_str(),
            group_name,
        },
        PushedMessage::Ids {
            conversation,
            message,
        } => Plaintext::Ids {
            conversation_id: conversation.as_uuid(),
            message_id: message.as_uuid(),
        },
    };
    Ok(serde_json::to_vec(&plaintext)?)
}

#[cfg(test)]
mod tests;
