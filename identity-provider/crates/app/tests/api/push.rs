//! A device asking to start over, then asking a code, wakes the approved device by a push notice
//! through the relay it named — what it says, and nothing of whom; a new message wakes it sealed.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::approvals::Device;
use crate::helpers::spawn_app;
use crate::helpers::{Account, TestApp, another_browser};
use crate::key_shares::first_device;
use crate::start_over::ask_to_start_over;

/// The notices the relay has heard, once there are `count`: they are sent in the background.
async fn heard(relay: &MockServer, count: usize) -> Vec<Value> {
    for _ in 0..200 {
        let received = relay.received_requests().await.unwrap();
        if received.len() >= count {
            return received
                .iter()
                .map(|request| serde_json::from_slice(&request.body).unwrap())
                .collect();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the relay heard fewer than {count} notices");
}

#[tokio::test]
async fn a_device_asking_to_start_over_then_a_code_wakes_the_approved_laptop() {
    let app = spawn_app().await;
    let relay = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/send"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "data": [{ "status": "ok", "id": "ticket" }] })),
        )
        .mount(&relay)
        .await;
    let (laptop, _) = first_device(&app).await;
    let (registered, body) = app
        .send(
            Method::PUT,
            &laptop.session,
            &format!("/api/keys/devices/{}/push", laptop.id),
            json!({ "relay": format!("{}/send", relay.uri()), "token": "ExponentPushToken[laptop]" }),
        )
        .await;
    let newcomer = Device::on(&app, another_browser(&app, &laptop.session).await).await;

    let (asked, _) = ask_to_start_over(&app, &newcomer).await;
    heard(&relay, 1).await;
    let (opened, _) = app
        .send(
            Method::POST,
            &newcomer.session,
            "/api/keys/devices/approval-requests",
            Value::Null,
        )
        .await;
    let notices = heard(&relay, 2).await;

    assert_eq!(registered, StatusCode::NO_CONTENT, "{body}");
    assert_eq!((asked, opened), (StatusCode::CREATED, StatusCode::CREATED));
    assert_eq!(
        notices[0],
        json!([{
            "to": "ExponentPushToken[laptop]",
            "title": "Start your history over?",
            "body": "Someone asked to start your history over. If it wasn't you, open Pīna'i to cancel it.",
            "tag": "start_over",
            "priority": "high",
            "ttl": 3600,
            "channelId": "sign-ins",
            "data": { "kind": "start_over" },
        }])
    );
    assert_eq!(
        (&notices[1][0]["title"], &notices[1][0]["tag"]),
        (&json!("Is this you?"), &json!("device_waiting"))
    );
    let said = serde_json::to_string(&notices).unwrap();
    for whom in [
        newcomer.id.to_string(),
        laptop.id.to_string(),
        "Web client".to_owned(),
    ] {
        assert!(!said.contains(&whom), "{said}");
    }
}

async fn dm(app: &TestApp, from: &Account, to: &Account, ciphertext: &[u8]) -> Value {
    let (sent, body) = app
        .send(
            Method::POST,
            from,
            "/api/dm",
            json!({ "recipient_address": to.address(app), "mls_ciphertext": B64.encode(ciphertext) }),
        )
        .await;
    assert_eq!(sent, StatusCode::CREATED, "{body}");
    body
}

/// Bob's message wakes Alice's approved laptop with the message sealed for it, data-only: no
/// words, no name, nothing of the message in the clear. Alice's own message wakes none of hers.
#[tokio::test]
async fn a_new_message_wakes_the_recipients_approved_device_sealed_for_it_never_the_senders() {
    let app = spawn_app().await;
    let relay = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/send"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "data": [{ "status": "ok", "id": "ticket" }] })),
        )
        .mount(&relay)
        .await;
    let (laptop, _) = first_device(&app).await;
    let alice = laptop.session.clone();
    let bob = app.sign_up("bob").await;
    app.send(
        Method::PUT,
        &alice,
        &format!("/api/keys/devices/{}/push", laptop.id),
        json!({ "relay": format!("{}/send", relay.uri()), "token": "ExponentPushToken[laptop]" }),
    )
    .await;
    for who in [&alice, &bob] {
        app.send(
            Method::PATCH,
            who,
            "/api/privacy",
            json!({ "contact_policy": "everyone" }),
        )
        .await;
    }
    dm(&app, &alice, &bob, b"alice's own").await;
    let sent = dm(&app, &bob, &alice, b"bob's words, MLS-sealed").await;
    let pushes = heard(&relay, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(relay.received_requests().await.unwrap().len(), 1);
    let pushed = &pushes[0][0];
    let sealed = B64
        .decode(pushed["data"]["sealed"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        pushed,
        &json!({
            "to": "ExponentPushToken[laptop]",
            "data": { "kind": "message", "sealed": pushed["data"]["sealed"] },
            "priority": "high",
            "ttl": 3600,
        })
    );
    assert!(sealed.len() > 32 + 16, "enc, then a ciphertext and its tag");
    let said = serde_json::to_string(&pushes).unwrap();
    for clear in [
        sent["id"].as_str().unwrap().to_owned(),
        sent["conversation_id"].as_str().unwrap().to_owned(),
        B64.encode(b"bob's words, MLS-sealed"),
        bob.actor_uri.clone(),
    ] {
        assert!(!said.contains(&clear), "{said}");
    }
}
