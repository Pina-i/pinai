# Pīna'i — Push notices

A device's app closes its WebSocket in the background, so what the instance pushes there — another
device asking to be approved, someone asking to start the history over, a new message — reaches
only the devices open at that moment. A phone hears of them with its app closed through a push:
the instance hands it to a relay, which hands it to the phone's platform service (FCM, APNs), which
wakes the phone. A notice about the account's devices carries fixed words (§§ 2–4); a new message
goes sealed for the phone's own key, which only its app opens (§ 6).

The instance cannot be its own relay: sending to an app through FCM or APNs takes a key of the app
publisher's, which no instance holds. So the app names the relay that holds it — the official app,
the official relay; a fork, its own — and the instance sends there. This is Matrix's pusher model.

## 1. Registrations

```
device_push_registrations — one per device (device_id, user_id, relay, token, updated_at)
```

- **`relay`**: the relay's address as the app gives it, an absolute `https` URL — `http` only on a
  loopback host, for a development instance or a test's fake relay —, with no credentials and no
  fragment, 512 bytes at most (`domain::e2ee::PushRelay`).
- **`token`**: what the relay knows the device by, 1–512 bytes of printable ASCII without spaces
  (`domain::e2ee::PushToken`) — Expo's `ExponentPushToken[…]`, FCM's and APNs' tokens. Whoever holds
  it can send the device notices, so it is never written to a log.

The device's own session sets and removes its registration (`domain::e2ee::may_register_push`):
a session that named that very device (`403 device_required` when it named none, `403
device_mismatch` when another), the caller's device (`404` otherwise), unrevoked (`403`). The write
decides under the device's row lock, which a revoke takes first: a revoke committed before it leaves
nothing written. No recent password: the app sets it again at each start, as the relay may hand it
another token, and removes it at its sign-out or once its user turned notices off.

A revoke deletes the registration in its own write (`identity-provider/specs/e2ee.md § 3.12`): a
revoked device is sent nothing. Deleting the device's row deletes it too.

```mermaid
sequenceDiagram
    participant Phone
    participant IdP
    Phone->>IdP: PUT /api/keys/devices/:id/push { relay, token }
    IdP->>IdP: may_register_push under the device's row lock
    IdP-->>Phone: 204
    Note over Phone,IdP: at each start, the token may have changed
    Phone->>IdP: DELETE /api/keys/devices/:id/push (sign-out, notices off)
    IdP-->>Phone: 204
```

## 2. When a notice is sent

Three things are told, each as its WebSocket push goes out — the device and trust notifiers queue
an alert beside it (`api::background::PushAlerts`), and nothing in the request waits for the
notice:

| What happened | Its WebSocket push | The notice |
|---|---|---|
| A device asks a code: an approval request opened (`identity-provider/specs/e2ee.md § 3.10`) | `approval_requested` | At once |
| A device registered for the first time | `device_joined` | `ARRIVAL_NOTICE_DELAY` (2 minutes) on, only if it still waits then: known, unrevoked, not approved, and asking no code — its request's notice went as it opened (`domain::e2ee::arrival_still_waits`). A device restored by its 24 words has approved itself by then |
| A device asks to start the history over (`identity-provider/specs/e2ee.md § 3.12`) | `start_over_requested` | At once |

`api::background::serve_push_alerts` takes the alerts off the queue — 256 waiting, 1024 under
way, the arrivals' delays included; past either, an alert is dropped and the drops warned about
once a minute at most — and hands each to `NotifyDevices`, a new message's (§ 6) to
`PushMessage`. It is best effort, as federation
delivery is: an alert dropped, waiting out its delay as the instance stops, or lost with a restart
costs a notice, never the event itself — the WebSocket push went, and the app reads the device
list, the open requests and the start over again when it is opened.

```mermaid
sequenceDiagram
    participant New as New device
    participant IdP
    participant Relay
    participant Phone as Approved phone (app closed)
    New->>IdP: POST /api/keys/devices (first time)
    IdP-->>IdP: device_joined + an arrival alert
    Note over IdP: 2 minutes: approved by its words? asking a code?
    New->>IdP: POST /api/keys/devices/approval-requests
    IdP-->>IdP: approval_requested + an alert
    IdP->>Relay: the notice, for the phone's token
    Relay->>Phone: FCM / APNs
    Phone->>IdP: opened: reads the open requests, shows "Is this you?"
```

## 3. Who is told

The account's devices (`domain::e2ee::push_recipients`):

- approved under the current generation — they can answer a code or cancel a start over; an
  account with no history key has none;
- with a live session that named them — a device signed out would open on a sign-in;
- holding a registration;
- never the device the notice is about.

A device's WebSocket being open doesn't hold the notice back: an app in front shows what the
WebSocket brought and leaves the notice unshown.

## 4. What a notice says

Fixed words, the same for everyone: no name — the account's, a device's — and no identifier. The
relay and the platform's service learn only that this device was told something, then
(`domain::e2ee::PushNotice`).

| Notice | Title | Body | `tag` / `data.kind` |
|---|---|---|---|
| A device waits | "Is this you?" | "A device is signing in to your account. Open Pīna'i to approve it or sign it out." | `device_waiting` |
| A start over | "Start your history over?" | "Someone asked to start your history over. If it wasn't you, open Pīna'i to cancel it." | `start_over` |

A notice replaces the one of its tag the phone shows: a device's arrival then its code leave one.

## 5. The relay protocol

Expo's push API is the protocol: a relay of our own takes the same message
(`infrastructure::push::ExpoRelays`). One `POST` to the registration's `relay`, its body a JSON
array of one message. A notice:

```json
[{
  "to": "<token>",
  "title": "Is this you?",
  "body": "A device is signing in to your account. Open Pīna'i to approve it or sign it out.",
  "tag": "device_waiting",
  "priority": "high",
  "ttl": 3600,
  "channelId": "sign-ins",
  "data": { "kind": "device_waiting" }
}]
```

A new message (§ 6), data-only — no `title`, no `body`, no `channelId`: Android then hands the
`data` to the app, woken in the background even when it was killed, which shows the notice itself
once it opened the seal:

```json
[{
  "to": "<token>",
  "data": { "kind": "message", "sealed": "<base64(enc ‖ ciphertext)>" },
  "priority": "high",
  "ttl": 3600
}]
```

`priority: high` wakes a dozing phone; `ttl` (`PUSH_NOTICE_TTL`, an hour) drops a push a phone
out of reach for longer would get late — opened, the app shows what is current anyway;
`channelId` is the notification channel the app creates (`PUSH_CHANNEL`).

A message is at most `PUSH_MESSAGE_MAX_BYTES` (4096) bytes, written as it is sent — the limit
Expo, FCM and APNs set on a whole message. One larger is not posted: the relay adapter answers it
`Delivery::TooLarge` at once (Expo would only say so in a receipt, which is not read), and a new
message then goes as its ids (§ 6.4).

The relay's address is one a device chose, so it is asked through the federation's screened client
(`specs/06-federation-authentication.md`, "Peer request policy"): private space refused on a
production instance, no redirect, its timeouts and body cap. The answer is read as Expo's tickets:
`ok` is sent; an error whose `details.error` is `DeviceNotRegistered` means the relay no longer
reaches the device — an app uninstalled, notices turned off — and the registration is forgotten,
only while it still holds that token (`PushRegistrations::forget`: a token registered since is
kept). Any other answer is warned about by its error code or HTTP status alone: the relay's words
name the token. Expo's receipts are not read.

## 6. A new message

The design wants a message shown on the phone as it reads — "Bob: on se voit demain ?" — while
the relay and the platform's service learn nothing of it: the instance seals what the WebSocket
would have pushed for the phone's own HPKE key, and the app opens it.

### 6.1 When

Each new message of a conversation, a DM or a group's, made here or delivered from another
instance — wherever the messaging notifier pushes `new_dm` to a recipient account
(`MessageNotifier::message`; `identity-provider/specs/direct-messages.md § 2`). The notifier is
decorated, as the device notifiers are (`PushAlerts::telling_members`): the WebSocket push goes as
before, and the message is queued beside it (`Alert::Message`). The sender's echo
(`MessageNotifier::echo`), an edit and a delivery failure are never queued. A message goes while
the app is open too: an app in front shows what the WebSocket brought and leaves it unshown.

### 6.2 Who

For each recipient account (`PushMessage`):

- never the sender's own account — a local DM's copy for the sender's other devices is pushed
  through `message` too —, nor an account whose presence on the board is `dnd`
  (`domain::e2ee::phones_hear_of`);
- its devices told as § 3 tells them — approved under the current generation, with a live session
  that named them, holding a registration — that hold an HPKE key to seal for
  (`domain::e2ee::message_push_recipients`). A device with none gets nothing.

Each such device gets its own copy, sealed for it. The instance tells no platform from another: an
iPhone app, which needs a Notification Service Extension to show a sealed message, keeps its device
from these pushes by registering none until it can.

### 6.3 What is sealed

The message as `new_dm` carries it (`infrastructure::realtime::dm_payload`), with the sender's
actor URI and the group's name, as JSON:

```json
{
  "kind": "message",
  "message": {
    "message_id": "<uuid>", "conversation_id": "<uuid>", "kind": "dm | group",
    "sender_address": "bob_k2m9x@idp.bob.test", "sender_display_name": "Bob",
    "mls_ciphertext": "<base64>", "created_at": "<RFC 3339>",
    "reply_to_id": "<uuid, when a reply>",
    "attachments": [{ "id": "<uuid>", "mime_type": "image/webp", "byte_size": 48213, "original_filename": "IMG_0042.webp" }]
  },
  "sender_actor_uri": "https://idp.bob.test/users/bob_k2m9x",
  "group_name": "Hikers"
}
```

`group_name` is there for a named group only. The MLS ciphertext is the message's own: the app
decrypts it through its receive path, as it would the WebSocket's.

### 6.4 Too large

A message whose push would pass `PUSH_MESSAGE_MAX_BYTES` (§ 5) — a long text, several
attachments — is sealed again as its ids only (`PushedMessage::Ids`):

```json
{ "kind": "message-ref", "conversation_id": "<uuid>", "message_id": "<uuid>" }
```

The app then reads the message with `GET /api/dm/:conversation_id/messages/:message_id`
(`identity-provider/specs/direct-messages.md § 4`, "One message"), which leaves the conversation
unread.

### 6.5 The sealing

HPKE (RFC 9180) in base mode for the device's HPKE key (`user_devices.hpke_public_key`,
`identity-provider/specs/e2ee.md § 3.3`), with the suite its key shares are sealed with
(`identity-provider/specs/e2ee.md § 3.11`) — DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
AES-128-GCM — through `hpke-rs` over RustCrypto, the implementation the clients' openmls uses
(`infrastructure::push::HpkePushSealer`):

- `info` = `pinai/push-message/v1`, as ASCII bytes (`PUSH_MESSAGE_INFO`);
- `aad` = `PINAI-PUSH-MESSAGE-v1\n<device_id>`, the device's id a lowercase hyphenated UUID
  (`push_message_aad`): a copy opens on the device it was sealed for only;
- `sealed` = standard base64, padded, of `enc` (32 bytes) followed by the ciphertext and its
  16-byte tag (`SealedPush::of`).

A fixed key pair, its seals of both kinds and their plaintexts are committed as
`identity-provider/crates/infrastructure/tests/fixtures/push-message-seal.json`, which the
instance's tests and the clients' open alike.

```mermaid
sequenceDiagram
    participant Bob
    participant IdP
    participant Relay
    participant Phone as Alice's phone (app closed)
    Bob->>IdP: POST /api/dm (MLS ciphertext)
    IdP-->>IdP: new_dm to Alice's sessions + a message alert
    Note over IdP: Alice not dnd; her approved phone, signed in, with an HPKE key
    IdP->>IdP: HPKE-seal the message for the phone's key
    alt fits in 4096 bytes
        IdP->>Relay: data { kind: message, sealed }
    else too large
        IdP->>Relay: data { kind: message, sealed(ids) }
        Phone->>IdP: GET /api/dm/:conversation_id/messages/:message_id
    end
    Relay->>Phone: FCM, data-only
    Phone->>Phone: open the seal, decrypt the MLS message, show "Bob: …"
```

## 7. Endpoints

| Endpoint | Description |
|---|---|
| `PUT /api/keys/devices/:device_id/push` | Bearer-auth. `{ relay, token }`, both required (axum's `422` without one; `400` naming the rule a value breaks): the device's registration, replacing the one held (§ 1). `204` |
| `DELETE /api/keys/devices/:device_id/push` | Bearer-auth. The device's registration removed, none held too; decided as the `PUT` is (§ 1). `204` |
