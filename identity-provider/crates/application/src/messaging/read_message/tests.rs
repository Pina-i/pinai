use domain::identity::ActorUri;
use domain::messaging::testing::contract::new_message;
use domain::messaging::{Member, Message, Role};

use super::*;
use crate::messaging::send_group_message::tests::{Group, crew};

fn read(g: &Group) -> ReadMessage {
    ReadMessage::new(
        g.accounts.clone(),
        g.remote_actors.clone(),
        g.store.clone(),
        g.store.clone(),
    )
}

async fn post(g: &Group, conversation: ConversationId, sender: &ActorUri) -> Message {
    Messages::record(&*g.store, &new_message(conversation, sender))
        .await
        .unwrap()
}

async fn unread(g: &Group) -> i64 {
    let listed = g
        .store
        .list_for(g.alice.id, &g.alice.actor_uri)
        .await
        .unwrap();
    listed[0].unread_count
}

#[tokio::test]
async fn a_member_reads_one_message_named_as_the_history_names_it_and_it_stays_unread() {
    let g = crew().await;
    let sent = post(&g, g.id, &g.bob.actor_uri).await;

    let read = read(&g).execute(g.alice.id, g.id, sent.id).await.unwrap();

    assert_eq!(read.message, sent);
    assert_eq!(read.sender_display_name.as_deref(), Some("bob"));
    assert_eq!(unread(&g).await, 1);
}

#[tokio::test]
async fn only_a_member_reads_a_message_and_only_of_that_conversation() {
    let g = crew().await;
    let sent = post(&g, g.id, &g.bob.actor_uri).await;
    let other = g
        .store
        .create_group(
            None,
            &[Member {
                actor_uri: g.alice.actor_uri.clone(),
                role: Role::Admin,
            }],
        )
        .await
        .unwrap();
    let elsewhere = post(&g, other.id, &g.alice.actor_uri).await;

    let stranger = read(&g).execute(g.eve.id, g.id, sent.id).await;
    let another_conversations = read(&g).execute(g.alice.id, g.id, elsewhere.id).await;
    let unknown = read(&g)
        .execute(g.alice.id, g.id, MessageId::generate())
        .await;

    assert!(matches!(
        stranger,
        Err(MessagingError::ConversationNotFound)
    ));
    for refused in [another_conversations, unknown] {
        assert!(matches!(refused, Err(MessagingError::MessageNotFound)));
    }
}

#[tokio::test]
async fn a_removed_member_reads_the_messages_up_to_their_removal_only() {
    let g = crew().await;
    let before = post(&g, g.id, &g.alice.actor_uri).await;
    g.store
        .remove_member(g.id, &g.bob.actor_uri, Some(&g.alice.actor_uri), None)
        .await
        .unwrap();
    let after = post(&g, g.id, &g.alice.actor_uri).await;

    let kept = read(&g).execute(g.bob.id, g.id, before.id).await;
    let unseen = read(&g).execute(g.bob.id, g.id, after.id).await;

    assert_eq!(kept.unwrap().message.id, before.id);
    assert!(matches!(unseen, Err(MessagingError::MessageNotFound)));
}
