use std::sync::Arc;

use domain::identity::{Accounts, RemoteActors};
use domain::messaging::{Conversations, Messages, MessagingError};
use domain::{ConversationId, MessageId, UserId};

use super::load_history::HistoryEntry;
use super::shared::{caller, reader_window, sender_name};

/// `GET /api/dm/{id}/messages/{message_id}`: one message of a conversation, read as the history
/// reads it, without marking the conversation read — what a phone woken by a push too large to
/// carry the message reads it by.
pub struct ReadMessage {
    accounts: Arc<dyn Accounts>,
    remote_actors: Arc<dyn RemoteActors>,
    conversations: Arc<dyn Conversations>,
    messages: Arc<dyn Messages>,
}

impl ReadMessage {
    pub fn new(
        accounts: Arc<dyn Accounts>,
        remote_actors: Arc<dyn RemoteActors>,
        conversations: Arc<dyn Conversations>,
        messages: Arc<dyn Messages>,
    ) -> Self {
        Self {
            accounts,
            remote_actors,
            conversations,
            messages,
        }
    }

    pub async fn execute(
        &self,
        reader: UserId,
        conversation: ConversationId,
        message: MessageId,
    ) -> Result<HistoryEntry, MessagingError> {
        let reader = caller(&*self.accounts, reader).await?;
        let window = reader_window(&*self.conversations, &reader.actor_uri, conversation).await?;
        let message = self
            .messages
            .find(message)
            .await?
            .filter(|m| m.conversation == conversation && window.shows_message(m.created_at))
            .ok_or(MessagingError::MessageNotFound)?;
        let sender_display_name =
            sender_name(&*self.accounts, &*self.remote_actors, &message.sender).await?;
        Ok(HistoryEntry {
            message,
            sender_display_name,
        })
    }
}

#[cfg(test)]
mod tests;
