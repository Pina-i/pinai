use std::sync::Arc;

use domain::UserId;
use domain::auth::Sessions;
use domain::e2ee::{
    Delivery, DeviceApprovals, MessageRecipient, PushRegistrations, PushRelays, PushSealer,
    PushedMessage, message_push_recipients, phones_hear_of,
};
use domain::identity::Accounts;
use domain::messaging::{ConversationKind, Conversations, MessageEvent};
use domain::presence::PresenceBoard;
use time::OffsetDateTime;

/// Sends a new message to the recipient's phones, sealed for each one's HPKE key: their apps,
/// closed, hear nothing on the WebSocket. Its ids only when the whole is too large for a push.
/// Best effort — what fails is warned about, never with a token — and a registration the relay
/// no longer reaches is forgotten.
pub struct PushMessage {
    accounts: Arc<dyn Accounts>,
    conversations: Arc<dyn Conversations>,
    board: Arc<PresenceBoard>,
    approvals: Arc<dyn DeviceApprovals>,
    sessions: Arc<dyn Sessions>,
    pushes: Arc<dyn PushRegistrations>,
    sealer: Arc<dyn PushSealer>,
    relays: Arc<dyn PushRelays>,
}

impl PushMessage {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        accounts: Arc<dyn Accounts>,
        conversations: Arc<dyn Conversations>,
        board: Arc<PresenceBoard>,
        approvals: Arc<dyn DeviceApprovals>,
        sessions: Arc<dyn Sessions>,
        pushes: Arc<dyn PushRegistrations>,
        sealer: Arc<dyn PushSealer>,
        relays: Arc<dyn PushRelays>,
    ) -> Self {
        Self {
            accounts,
            conversations,
            board,
            approvals,
            sessions,
            pushes,
            sealer,
            relays,
        }
    }

    pub async fn execute(&self, to: UserId, event: &MessageEvent, now: OffsetDateTime) {
        if let Err(e) = self.tell(to, event, now).await {
            tracing::warn!(error = ?e, user_id = %to, "a message push went unsent");
        }
    }

    async fn tell(
        &self,
        to: UserId,
        event: &MessageEvent,
        now: OffsetDateTime,
    ) -> anyhow::Result<()> {
        let held = self.pushes.held(to).await?;
        if held.is_empty() {
            return Ok(());
        }
        let Some(account) = self.accounts.find(to).await? else {
            return Ok(());
        };
        let presence = self.board.state(&account.actor_uri);
        if !phones_hear_of(&account.actor_uri, presence, &event.message) {
            return Ok(());
        }
        let trust = self.approvals.trust(to).await?;
        let sessions = self.sessions.of_user(to).await?;
        let recipients = message_push_recipients(&trust, &held, &sessions, now);
        if recipients.is_empty() {
            return Ok(());
        }
        let group_name = match event.kind {
            ConversationKind::Group => self
                .conversations
                .find(event.message.conversation)
                .await?
                .and_then(|group| group.name),
            ConversationKind::Dm => None,
        };
        let whole = PushedMessage::Whole {
            event,
            group_name: group_name.as_deref(),
        };
        for recipient in recipients {
            let device = recipient.device;
            match self.deliver(&recipient, whole).await {
                Ok(Delivery::Sent) => {}
                Ok(Delivery::Gone) => {
                    if let Err(e) = self.pushes.forget(to, device, &recipient.to.token).await {
                        tracing::warn!(error = ?e, device_id = %device, "a push registration gone stays");
                    }
                }
                Ok(Delivery::TooLarge) => {
                    tracing::warn!(device_id = %device, "a message push went unsent: too large");
                }
                Err(e) => {
                    tracing::warn!(error = ?e, device_id = %device, "a message push went unsent");
                }
            }
        }
        Ok(())
    }

    async fn deliver(
        &self,
        recipient: &MessageRecipient<'_>,
        whole: PushedMessage<'_>,
    ) -> anyhow::Result<Delivery> {
        let sealed = self.sealer.seal(recipient.key, recipient.device, whole)?;
        match self.relays.send_sealed(recipient.to, &sealed).await? {
            Delivery::TooLarge => {
                let ids = self
                    .sealer
                    .seal(recipient.key, recipient.device, whole.ids())?;
                self.relays.send_sealed(recipient.to, &ids).await
            }
            delivery => Ok(delivery),
        }
    }
}
