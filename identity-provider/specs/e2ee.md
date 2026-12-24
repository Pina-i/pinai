# Pīna'i — End-to-End Encryption (MLS)

All direct messages and group conversations are end-to-end encrypted using
**MLS (RFC 9420)**. The identity-provider serves three roles: an OIDC
authentication endpoint, a key directory, and an MLS Delivery Service. It
never sees plaintext message content.

For the protocol-level explainer of MLS itself (TreeKEM, KeyPackages,
commits, epochs), see `identity-provider/specs/e2ee-protocols-overview.md`.
This document is the integration spec.

---

## 1. Principles

Three properties define the system:

1. **The user's devices decide which devices are theirs; the IdP carries
   what it can't read.** Each user picks an identity-provider
   (`alice@idp.alice.com`). That IdP signs every device's long-lived
   cryptographic identity — the attestation the rest of the network checks —
   and carries every message, archive entry and key share without being able
   to read them. Which devices the account's existing conversations and its
   passphrase reach is the user's own devices' call: a new device counts once
   one of them approves it with a short code, or once the account's 24 words
   are typed on it (§ 3.9) — or, when none of them has been used for a week,
   by its own start over (§ 3.12), which the user's contacts see (§ 6.14). Contacts
   take the IdP's attestation instead — what
   that leaves open is in § 2. The IdP never holds a message-decryption key,
   the passphrase or the key it derives.
2. **Per-device, not per-user, identity.** Every device generates its own
   Ed25519 Device Root Key (DRK) and gets a fresh attestation from the IdP.
   New devices join existing conversations through standard MLS: an Add commit
   one of the user's devices makes for a device it approved, or — when none of
   them is left in a conversation — the new device's own external commit, which
   only an approved device may post, and which its contacts there see unless
   the conversation holds the proof of its approval (§ 6.14); no master secret
   has to be smuggled around.
3. **History is on by default, under one passphrase per account.** The
   account's first device mints a 24-word passphrase: the account's history
   key, in generations (§ 3.6). Every device holding it re-encrypts each
   decrypted plaintext under the History Archive Key it derives, and uploads
   it to an opaque server-side archive — there is no switch to stop it; the
   device that approves a new one with the code shares the words with it,
   sealed (§ 3.11), so a device approved with the code restores past messages
   by itself. An account that lost every device and the words loses its
   archive and starts over with a new passphrase, once none of its approved
   devices has been used for a week (§ 3.12) — the explicit
   security/usability trade-off this system accepts.

```mermaid
flowchart TB
    subgraph identity ["Identity layer"]
        IdP["IdP signing key<br/>(JWKS)"]
        DRK["Device Root Key<br/>(per device, Ed25519)"]
        Leaf["MLS leaf signing key<br/>(per KeyPackage)"]
        Others["The account's other devices"]
        IdP -->|signs attestation| DRK
        DRK -.->|signs the leaf binding| Leaf
        DRK -->|approves, or is approved by| Others
    end
    subgraph message ["Message layer"]
        MLS["MLS group state<br/>(per conversation)"]
        Ratchet["Per-epoch ratchet<br/>(per-message keys)"]
        MLS --> Ratchet
    end
    subgraph history ["History backup layer (on by default)"]
        Pass["24-word passphrase<br/>(the account's, in generations)"]
        Salt["The generation's salt<br/>(server-stored)"]
        HAK["History Archive Key<br/>(Argon2id)"]
        Archive["Encrypted plaintext archive<br/>(server, opaque)"]
        Share["Key share<br/>(the words sealed for one<br/>approved device, server, opaque)"]
        Pass --> HAK
        Salt --> HAK
        HAK --> Archive
        Pass -->|sealed for a device it approved| Share
    end
    Leaf -.->|signs messages in| MLS
```

---

## 2. Threat model

Below, **the instance** is the user's identity provider acting on its own — its server, its
database, its routes and pushes, and whoever runs it through them. The code a device runs is set
apart: a web app runs what its host serves, so for a web app the user's own instance serves, the
rows below that name the instance don't hold ("What is not protected").

### What is protected

| Threat | Mitigation |
|---|---|
| The database or one of its backups leaks; an operator browses it | It holds nothing that opens a message, the archive or the passphrase: MLS ciphertexts, the archive sealed under the HAK, key shares sealed for one device's HPKE key each; the salts, check values, public keys, signatures and the handshake's messages open none of them (§ 8) |
| The network reads a conversation | Only MLS ciphertext crosses, over HTTPS; per-message keys are derived inside MLS on the devices, never transmitted |
| Another instance reads a conversation it carries | It carries MLS ciphertext only; it reads what a device it attests for one of its own users is let into ("What is not protected") |
| The instance puts a leaf key of its own under one of the user's devices' credentials, in a KeyPackage it serves, to read a conversation in that device's place | Every leaf credential carries the device's leaf binding, its DRK's signature over the leaf's signature key (§ 3.4), and every device checks it on every add and on every leaf it meets: without the DRK's private half, the instance makes none |
| A peer instance serves a forged KeyPackage for one of its users | The leaf credential carries the peer's attestation, verified against its JWKS, and the leaf binding, verified against the attested DRK (§ 3.4). A device the peer attests for itself is its users' trust ceiling, as below |
| The instance slips a device of its own into the user's existing conversations | Shown, not prevented — the price of a user who lost every device coming back (§ 6.14). The user's devices add only devices they approved (§ 3.9), but a device can commit itself in: the instance can bring one in through a faked start over, or by attesting a device that joins by itself. Each contact there sees "⚠ Alice is now writing from a new device." unless the newcomer's leaf proves its approval — the words a leaf of the account already there carries, a code by such a device's DRK, or the DRK of a leaf already there: the same device, back (§ 3.4) —, which the instance can't sign; the user's own devices still there announce it and commit it out (§ 3.4, § 3.9). Someone with only the password can't: the instance takes an external commit only from a device approved under the current history key, so they would have to start over, which waits until none of the user's devices has been used for 7 days (§ 3.12) |
| The instance reads the archive or the passphrase | The HAK derives from the passphrase, which never reaches the instance in the clear: a device shares it only with a device it approved with the code, sealed for that device's HPKE key and signed by its own DRK (§ 3.11) |
| The instance shows its own device just as the user signs in elsewhere, for the user to approve | Approving takes the 6-digit code the new device shows, the password of a SPAKE2 exchange: without it, the instance gets at most two guesses per code — one against each side —, a one-in-five-hundred-thousand chance, and each guess costs the user a code, asked for or typed: a device draws a new code for each exchange, runs one exchange per code, and opens the next by itself only when nobody answered within ten minutes of its own clock (§ 3.10) |
| The instance changes the approval public key, to approve a device itself | A device holding the passphrase derives the key itself, compares, trusts nothing new and warns on a mismatch (§ 3.9) |
| A device nobody approved appears on the account | No device of the user's adds it to a conversation or sends it the passphrase; each one holding the current passphrase that sees it in the device list announces it — "Not you? Sign it out." The list is the instance's: a device it leaves out is caught only if met as a leaf in a conversation one of the user's devices is in ("What is not protected", § 3.9) |
| The instance starts the history over from a device of its own | The new generation's setter isn't a device the others approved: they refuse the generation and warn — "Your history was reset from a device you haven't approved." —, and never approve that setter, which would hand it everything. The way back is a start over from one of the user's own devices (§ 6.11) |
| Someone with only the password starts the history over from a device of their own | A device the account's devices haven't approved starts over only through a request (§ 3.12): every approved device is told, any of them cancels it at once, and it matures only once no approved device has been used for 7 days — never while the user uses any of their devices (§ 6.13) |
| Someone with only the password signs the user's devices out for good | An approved device is revoked only from an approved device (§ 3.12): a device nobody approved revokes only devices nobody approved, and itself |
| Someone with only the password renames the user's devices to mislead them — which to revoke, which asks to be approved | An approved device is renamed only from an approved device, by Revoke's rule (§ 3.12), and a device's automatic name changes only from a session that named that very device (§ 5, "Key directory rules"). What a device nobody approved is called proves nothing: its automatic name is its own claim, as its `User-Agent` was, so it can call itself "Alice's MacBook Air". What stands is the approval code it shows on its own screen, which the user types on a device of theirs (§ 3.10) |
| Someone with only the password speaks as one of the user's devices | A session speaks only for a device whose root key it holds: naming a device on a session takes that key's signature over the session, and so does giving the device another root key, which would drop its approvals (`identity-provider/specs/auth.md § 1`, "Sessions and devices") |
| Someone with only the password turns the second factor on, to lock the user's devices out of signing in until a start over matures | Once the account has a history key, only an approved device turns it on (`identity-provider/specs/auth.md § 3`) |
| Someone with only the password erases the history backup a device added later restores from, fills it ahead of the user's devices, or signs the user's devices out | Once the account has a history key, only an approved device saves to the backup or clears it (§ 3.8), or signs the other devices out (`identity-provider/specs/auth.md § 1`, "Sessions and devices") |
| A device is lost or stolen | Revoke it from an approved device — MLS Remove commits leave it out of every later epoch, the approvals it signed and the key shares it sent or was sent are dropped, the directory hands out no KeyPackage of it (§ 6.6) — and, if it held the 24 words, replace them from one of the user's devices holding them (§ 6.12): only a new generation cuts its words off |
| A member removed from a group, or gone from it, keeps reading | Every device of theirs is committed out by MLS Remove commits (§ 6.8): nothing sent from the next epoch on decrypts for them, whatever reaches them |
| Replay / reorder / forging by transport | MLS application-message authentication + epoch ordering — handled inside the protocol |

### What is not protected

- **A device the user's instance attests, in the conversations others add the user to.** A contact
  founding a DM with the user, or a group adding the user, adds every device the instance attests
  for the user (§ 6.5) — one of the instance's own included. It reads what is sent there until one
  of the user's devices in the conversation, holding the current passphrase, meets its leaf, finds
  its root key unlisted or unapproved and announces it (§ 3.9) — and it is committed out only if
  the instance carries the commit: the instance's Delivery Service can refuse it, drop it or never
  forward it, and can withhold the Welcomes that would bring the user's devices in.
- **A device the user's instance brings into the user's existing conversations by itself.** With a
  faked start over, or its own word that a device of its own is approved, the instance can have
  that device commit itself into every conversation the user is in (§ 6.14). It reads what is sent
  there from then on — never before: the group brings no past message, and the archive opens only
  with the words. Each contact there sees the line "⚠ Alice is now writing from a new device."
  (§ 6.14); the user's own devices still in the conversation announce it and commit it out, if
  the instance carries the commit. Where none of them is left, only the line tells.
- **Conversations the instance opens in the user's name.** With a device of its own and the
  user's account, it can found a DM's group before the user's devices do, befriend someone as the
  user, or create a group as the user: none of the user's devices is ever added there, so none
  meets its leaf. It speaks as the user in them, and it can keep them out of what the user's
  devices are shown.
- **A device a contact's instance attests for that contact.** The user's devices can't see a
  contact's approvals: they add every device the contact's instance attests to the conversations
  the user opens with them, and to a group when it gains that contact. Closing this, and the two
  points above, takes user identity keys that contacts check, beyond this system.
- **Anyone holding the 24 words and a session.** Approving a device by the passphrase, they have
  it added to every existing conversation by the user's devices, and restore the archive. A
  revoked device that held the words keeps them, as does anyone who saw them. Cutting them off is
  replacing the words (§ 6.12) from one of the user's devices holding them — or, with none left,
  starting over (§ 6.11): a new generation, the old words opening nothing; the replacement
  re-saves the history the device holds under the new words, a start over erases it.
- **Who holds the passphrase.** Each device's `history_generation` is that device's own report,
  carried by the instance: "held by N devices" is shown as the list says, among the devices found
  approved.
- **Who set a generation.** `set_by_device` is the instance's word: naming a device the user
  approved, it hides a reset from the warning on every device, and sends them to the reset page
  as after a replacement of the words. A device catches only the lie about itself — a generation
  said to be its own while it set none.
- **Someone with only the password.** Their device is announced and kept out of the existing
  conversations and the passphrase. It speaks for no device of the user's — naming one takes its
  root key —, turns no second factor on, saves nothing to the history backup and erases nothing
  of it, and signs out none of the user's approved devices but through a browser they share: it
  can't sign the other devices out nor revoke an approved one, yet it still revokes the devices
  nobody approved — a new device waiting for its approval, the devices from before a start
  over —, a web app's with its browser and that browser's other web apps, an approved one's
  included (§ 3.12). Their device still gets into the conversations contacts open with the user
  from then on (above). A start over from it is only a request: every approved device is told and
  may cancel it, and it waits while any approved device is in use (§ 3.12). What that leaves:
  - **An account none of whose approved devices is used for 7 days** — lost, or simply left
    alone. The thief's request matures: their device becomes the account's root of trust, the
    existing conversations out of the user's reach. The way back is a password reset
    (`identity-provider/specs/auth.md § 7`, "Changing the password"), which ends every session,
    the thief's too, then a start over from one of the user's devices, which waits a week after
    the thief's device was last used (§ 6.13).
  - **A request told to live sessions only.** `start_over_requested` reaches the approved devices
    signed in at that moment; the others learn of it when they next load (§ 3.12). A device
    signed out, for whatever reason, is told once the user signs in on it again, which is a use
    and pushes the request a week further.
  - **An account that lost every device.** The user's new device is not approved either, so the
    thief may revoke it, which cancels its request, and race it to the next generation once their
    own request matures. A password change ends the thief's sessions, after which the user's
    request is the only one left to mature.
  - Beyond that, the instance's own powers: the rule is the instance's to keep ("Trust
    ceiling").
- **The user approving a device that isn't theirs.** The code proves that the two devices speak to
  each other, not whose the new one is: the prompt names the device ("New sign-in on Chrome on
  Android"), and "Not me" signs it out.
- **The code a device runs.** Whoever hosts the web app a user opens — the user's instance,
  another, or the official one — can change its code, and that code does what the device does:
  reads the passphrase, approves a device. The desktop app runs the code it was installed with
  (`app://pinai`), never code an instance serves.
- **The instance erasing what it stores.** It controls the database: it can drop the archive, a
  key share, an approval or a message — never read or forge one it stores. It can go back on the
  account's history key, too: the user's devices refuse a generation below one they have seen
  and save nothing meanwhile (§ 3.9), a start over can't move past it — the instance takes only
  the generation after its current one, and a device never sets one it has seen —, and only the
  instance putting the key back restores saving. A dropped archive loses
  past messages on new devices; the devices that read them keep them.
- **Metadata.** The instance knows who is in each conversation, when commits happen, message
  ordering and sizes, the sender device of each message, and which devices share the passphrase
  with which. There is no sealed sender and no anonymous credential.

### Lost everything

An account that lost every device and the 24 words starts over (§ 6.11): a new device asks, waits
until none of the account's approved devices has been used for 7 days — they are lost, so none is
—, then sets the next generation — a recent password, the archive erased — and becomes the
account's new root of trust, approved by its own new words; the lost devices, approved under no
generation any more, are revoked from it. It comes back into the account's existing conversations
by itself (§ 6.14) and reads them from then on — the group brings no past message, and the
archive was erased —; each contact there sees "⚠ Alice is now writing from a new device.":
nothing left in the conversation proves the new device the user's (§ 9, "The line where nothing
is wrong"). It commits the lost devices' leaves out. Devices that still exist hold the old
passphrase: they refuse the new generation, as one set by a device they never approved, and warn,
until the user puts one back — it asks to be approved and its code is typed on the new device (the
two approve each other, the new device shares the new passphrase, and adds it back to the
conversations it committed it out of) — or types the new words on it.

### Trust ceiling

To the rest of the network, a device of the user's is one the user's instance attests (§ 3.2):
contacts trust its attestation, as they trust the instance's OIDC tokens. The instance — or
whoever holds its signing key — can therefore attest a device of its own. The user's devices never
add such a device to their conversations, nor share the passphrase with it; it can commit itself
into them, which shows (§ 6.14). It is let into the conversations contacts open with the user —
until one of the user's devices, there, meets it and commits it out, and only if the instance
carries that commit —, and it can open conversations of its own in the user's name, where none of
the user's devices ever is. This is the ceiling OIDC already imposes — a compromised IdP issues
access tokens for the user too —, made explicit.

What this trust does **not** grant:
- Reading the messages of a conversation its device wasn't added to — MLS keys live on the
  devices, and forward secrecy deletes past per-message keys once used (a device keeps only those
  of messages it hasn't read yet, from its last five epochs — § 6.3)
- Reading the history archive or the passphrase — sealed under the HAK, and for approved devices'
  HPKE keys
- Joining the user's existing conversations unseen, or receiving the passphrase — the first takes
  a proof of approval its contacts check in the conversation, the second an approval: the instance
  can sign neither
- Speaking in a conversation as one of the user's devices — every leaf it holds is bound to the
  device's DRK (§ 3.4)
- Approving a device by changing the approval public key — a device holding the passphrase checks
  it
- Reading what a device keeps — its private keys and its MLS state never leave it, and the
  passphrase leaves it only sealed in a key share (§ 8)

### Out of scope (non-goals)

- **Traffic analysis.** No padded delivery, no cover traffic, no mixnets.
- **Endpoint compromise.** Full device compromise breaks all bets, as
  with every E2EE system.
- **Cross-IdP plaintext fallback.** Conversations with a peer who can't
  speak the federated MLS handshake gracefully fail.

---

## 3. Elements

### 3.1 Device Root Key (DRK)

An Ed25519 keypair generated once on first sign-in to a device. The
private half lives in IndexedDB, encrypted at rest under a non-
extractable AES-256-GCM device key. The public half is sent to the IdP
exactly once — the IdP signs an attestation binding it to the user.

The DRK is *long-lived* by default (1-year attestation, silent renewal
when within 30 days of expiry). It's not used to sign MLS application
messages directly; that's the leaf signing key (§ 3.5). The DRK
binds the device's IdP-attested identity to whatever leaf signing keys
that device produces, by signing each one: the leaf binding (§ 3.4).

### 3.2 IdP attestation

A signature by the IdP's existing JWKS key (the same one that signs
OIDC tokens and HTTP Signatures) over the `IDP-ATTEST-v1` canonical
bytes of § 7.2: the account's actor URI, the device id, the DRK, the
attestation's expiry and the key's `kid`.

The signature lives inside every MLS leaf credential the device
produces. Peers verify by fetching the issuer's JWKS, looking up the
key by `kid`, and validating the signature.

### 3.3 Device HPKE key

Each device also makes an HPKE key pair (RFC 9180, DHKEM(X25519, HKDF-SHA256)) once, beside its
DRK, and keeps the private half in its sealed store. Its public half — a raw 32-byte X25519 key —
is what the account's other devices encrypt to: the passphrase they share with it (§ 3.11). The
DRK signs it over the `PINAI-DEVICE-HPKE-v1` canonical bytes of § 7.2: the account's actor URI,
the device id and the key.

The instance checks only the key's length. A low-order key is refused by the sender's HPKE —
X25519 then gives the all-zero shared secret (RFC 9180 § 7.1.4) —, so a sender must never skip
that check.

The device registers the key with its DRK: `POST /api/keys/devices` takes `hpke_public_key` and
`hpke_key_signature` together, and refuses the registration (`400`) unless the DRK sent in the same
request verifies the signature. Both are optional — a device registering without them is attested
all the same, and holds no HPKE key until it sends one.

**The chain a device verifies.** A device trusts another device's HPKE key only through the
attestation the instance already signs, and checks every link itself, from what `GET
/api/keys/devices` lists for that device:

```mermaid
flowchart LR
    JWKS["Instance key<br/>(JWKS, by attestation_kid)"]
    DRK["drk_public_key"]
    HPKE["hpke_public_key"]
    JWKS -->|"attestation_signature over IDP-ATTEST-v1"| DRK
    DRK -->|"hpke_key_signature over PINAI-DEVICE-HPKE-v1"| HPKE
```

1. The device isn't revoked: `revoked_at` is null.
2. The instance's key named by `attestation_kid` verifies `attestation_signature` over the
   `IDP-ATTEST-v1` bytes rebuilt from the account's actor URI, the device id, `drk_public_key`,
   `attestation_expires_at` and `attestation_kid`; `attestation_expires_at` is still ahead, with
   the 5 minutes of clock skew § 3.4 allows.
3. `drk_public_key` verifies `hpke_key_signature` over the `PINAI-DEVICE-HPKE-v1` bytes rebuilt
   from the actor URI, the device id and `hpke_public_key`.

**The key follows the DRK that signed it.** On each registration:

| Registration | Brings a key | Brings none |
|---|---|---|
| First (no attestation yet) | stored | none held |
| Renewal (the same DRK) | replaces the one held | the one held is kept |
| Rotation (another DRK) | replaces the one held | the one held is cleared — only the old DRK signed it |

Revoking a device clears its HPKE key in the same write that sets `revoked_at`.

### 3.4 MLS leaf credential

Every MLS leaf carries a `BasicCredential` whose identity bytes are
this JSON:

```json
{
  "v": 2,
  "actor_uri": "https://idp.alice.com/users/alice_xK9mP",
  "device_id": "550e8400-e29b-41d4-a716-446655440000",
  "drk_pub": "<base64>",
  "idp_att": {
    "issuer": "https://idp.alice.com",
    "kid": "key-2026-01",
    "expires_at": "2027-05-14T12:00:00Z",
    "signature": "<base64>"
  },
  "leaf_binding": "<base64>",
  "approvals": [
    {
      "by": "passphrase",
      "generation": 2,
      "approval_public_key": "<base64>",
      "signature": "<base64>"
    },
    {
      "by": "device",
      "device_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
      "signature": "<base64>"
    }
  ]
}
```

`leaf_binding` is the DRK's Ed25519 signature over the
`PINAI-LEAF-BINDING-v1` canonical bytes of § 7.2: the actor URI, the
device id and the leaf's signature public key — the raw 32-byte Ed25519
`signature_key` of the LeafNode the credential sits in. The attestation
and the DRK are public, so without the binding anyone holding them — the
instance first — could pair them with a leaf key of its own in a
KeyPackage it serves; with it, only the device that holds the DRK makes a
leaf under its credential.

`approvals` says how the device was approved (§ 3.9) — every approval it holds,
the words' first, then its partners' by device id:

- **By the words** (`by: "passphrase"`): the approval it makes with the approval
  key of the generation it holds (§ 3.7) when it comes to hold the words — set by
  it, typed on it or shared to it —, beside that generation and the key's public
  half. It carries it while its words give the key in force: words a later
  generation replaced approve nothing any more.
- **By a code** (`by: "device"`): its partner's approval from the handshake
  (§ 3.10), by the partner's root key, `device_id` the partner's — the one the
  device asking verifies under the root key the exchange gave and keeps as the
  exchange ends. The device answering, which holds the words, keeps none.

Both are signatures over the `PINAI-DEVICE-APPROVAL-v1` bytes of § 7.2: the actor
URI, the device id and its DRK — the credential's `drk_pub`. A device approved by a
code that later gets the words carries both; one with no approval carries none, and
the key is left out. An approval binds the root key it was made over: once the DRK
changes, the partners' approvals of the old one leave the credential, and the words'
approval is made again over the new one. The device takes them from what it keeps —
its words, its partners' approvals —, never from the device list, and the instance
can't alter them: the credential is the LeafNode's, signed by the leaf key, itself
bound to the DRK. An approval a receiver can't read — another kind, a field missing
— is left out, never a reason to refuse the leaf.

Receivers verify in this order:

1. Parse JSON; reject if `v !== 2`.
2. `idp_att.issuer` must be exactly the origin of `actor_uri` — scheme,
   host and port as browsers write an origin, no path —: an
   attacker-controlled IdP must not be able to attest someone else's
   actor.
3. `expires_at` must be in the future (5-minute clock-skew slack).
4. Fetch the issuer's JWKS from `<issuer>/.well-known/jwks.json`
   (10-second timeout, 1-hour client-side cache, refetched on a signature
   that fails — § 7.4), look the key up by `kid` and verify the signature
   over the `IDP-ATTEST-v1` bytes rebuilt from the credential.
5. `drk_pub` verifies `leaf_binding` — Ed25519, strict — over the
   `PINAI-LEAF-BINDING-v1` bytes rebuilt from `actor_uri`, `device_id` and
   the LeafNode's signature key.

A KeyPackage claimed for an actor's device must also name that very actor
and device; one naming another is refused as a forged one is. An issuer
that can't be reached settles nothing: a claimed KeyPackage is then not
added, and a leaf met is left as it is and checked again the next time it
is met. A verdict holds for the leaf as it stands: an Update over it, or
another leaf at its index, is checked anew.

Every device runs these checks on every leaf it adds — the KeyPackage's —
and on every leaf it meets: in a Welcome's ratchet tree, in a commit that
adds one, and a leaf replaced by an Update or by a commit's path. A leaf
failing them is never added, and one met in a group is warned of and
committed out — if the instance carries the commit — by any device of the
group, holding the passphrase or not: the checks need no approval. An
attestation that only expired is no forgery: such a leaf is warned of and
left in place — its device brings it current when it renews (Keeping
leaves current) — so a member away for a year isn't shut out of groups
nobody would add them back to; a malformed credential, an issuer that
isn't the actor's, an attestation or a binding that doesn't verify are
committed out. A contact's leaf is
trusted on its attestation and leaf binding; a leaf of the device's own
account also needs the device list to list its device with the
credential's `drk_pub`, approved over that root key (§ 3.9) — one that
doesn't is announced, and committed out under the same proviso, by a
device holding the current passphrase.

After verification, the leaf is trusted as "actor X's device Y." MLS's
own LeafNode self-signature handles per-message integrity.

**A newcomer's approvals.** A device that commits itself into a group (an
external commit, § 6.14) is proven its account's when its credential carries,
against the group as the commit leaves it — never the device list, which is
the instance's:

1. **A words approval** whose `approval_public_key` another leaf of the same
   account in the group carries in a words approval of its own — that one
   verifying under the key over that leaf's bytes —, at the newest generation
   the account's leaves there carry, and verifying under that key over the
   newcomer's own bytes. Words a later generation replaced prove nothing,
   whoever kept them; an approval that doesn't verify counts no generation.
2. **Or a code approval** whose `device_id` names another device of the
   account with a leaf in the group, verifying under that leaf's `drk_pub`
   over the newcomer's bytes — never under a key the newcomer's own credential
   carries, nor a leaf carrying the newcomer's DRK.
3. **Or a leaf of its own**: the same account, device id and `drk_pub` on a leaf
   there already, or on one its commit puts out. It is a device back in the
   conversation (§ 6.14), not a new one, and its leaf binding, checked above,
   shows it holds that DRK. The same device id over another DRK proves nothing.

The member checks every signature itself, over the bytes it rebuilds from each
credential: an approval read is no proof until it verifies. A newcomer whose
leaf the checks above show forged is proven by nothing. Anything else is not
proven, and shows (§ 6.14, "The line").

**Keeping leaves current.** A leaf carries the attestation and the
approvals of the moment its credential was made, and neither a renewal
(§ 6.7) nor a new approval reaches it: a member joining once that
attestation expired would meet an expired leaf, and a leaf made before the
words came would say nothing of them. So after each registration, and once
its approvals change — the words typed or shared, a new generation, a
code's approval landing, words a later generation replaced —, a device
commits in every group it holds an update of its own leaf, over the same
signature key, carrying the credential it would make now — one commit per
group and change, none where its leaf already carries it. The KeyPackages
it publishes from then on, a group it founds and its external joins
(§ 6.14) carry that credential too; a leaf added from a package published
before is brought current the same way. A refresh that fails is tried
again at the next sync, and holds back nothing else of it: the user's
other devices are still added.

### 3.5 KeyPackage

A single-use bundle the device publishes ahead of time so peers can
add it to groups without a round-trip. Each KeyPackage contains the
device's leaf-signing public key — the one it bound, which every
KeyPackage it makes carries until it binds another — + the device's full credential
(§ 3.4), its leaf binding signing that very key + MLS protocol fields
(HPKE init key, capabilities, lifetime). The server stores them in an
inventory keyed by `(user_id, device_id)`; peers claim one atomically
when adding the user to a conversation.

In each group the device signs with the key its leaf there carries — the
one of the KeyPackage it joined through, or the one it founded the group
with — which peers verify its messages and commits against. Every key the
device published stays in its MLS store, and a key it binds later, after a
reload, signs only where its leaf carries that key.

A device keeps its stash topped up to the cap — 100 per device by
default — whenever the server reports it at or below the refill
threshold (20, `needs_refill = true`), or doesn't list the device at
all. It checks when it enters the app, every 6 hours while it stays
open, and whenever the IdP pushes `key_packages_low`: each live
session reads its own device's count from `GET
/api/keys/packages/status` and uploads the difference (§ 6.9).

The IdP pushes `key_packages_low` to the owner's live sessions when a
claim leaves one of their devices at the threshold, or finds no
package left; a refused claim pushes nothing. An offline device makes
up a missed push on its next start. KeyPackages live 30 days, so a
device left unopened for longer can't be added to a group until it is
opened again.

A KeyPackage's MLS lifetime is a year, not openmls's default 12 weeks: every member checks it as it
applies the add, with no way to skip it, so a member away a few weeks would otherwise be unable to
apply an add made meanwhile, and stop reading that conversation. A leaf added from a KeyPackage
keeps that lifetime until its device commits, and nothing refreshes leaves on a schedule: so no
device joining a group, by a Welcome or by itself (§ 6.14), checks the lifetime of the leaves
already there, or a member who never commits would keep every new device out a year on. A
KeyPackage is still checked when it is added.

### 3.6 24-word recovery passphrase

A BIP-39 mnemonic of 24 words — 256 random bits — generated client-side by an account's first
device, on its first sign-in. Its only job is to derive the History Archive Key — losing it means
losing past messages on a fresh device, not losing your account.

It belongs to the account, not to a device, and the account has one at a time, in
**generations**: the first device makes generation 1, and a new passphrase — the next
generation — is made only when the current one is lost (no device holds it and the words are
gone) or must be replaced (a revoked device, or someone the user no longer trusts, holds it):
a replacement from a device approved under it, at once (§ 6.12), or a start over from any other,
through a request that waits until no approved device is in use (§ 3.12, § 6.11). A new
generation erases the archive (§ 3.8): what was saved under the old passphrase could no longer be
opened.

```mermaid
stateDiagram-v2
    [*] --> None: the account is created
    None --> G1: its first device sets generation 1
    G1 --> G2: the passphrase lost or replaced — generation 2 (a recent password; from a device not approved, a matured request), the archive erased
    G2 --> Gn: lost again — the next one, the same way
```

A device signing in to an account that has a history key (`GET /api/history/key`) gets the words
one of two ways (`/onboarding/recovery-restore`): approved with the code by a device of the
account (§ 3.10), it is sent them by the device that approved it (§ 3.11, § 6.10); or the
user types them (§ 6.4), which approves it (§ 3.9). Either way it checks them against the
generation, keeps them, approves itself with them, archives under the same key from then on and
restores the archive. There is no third way in: a device that is neither approved nor holds the
words stays on that page, publishes no KeyPackage — so none of the account's devices, nor any
contact's, adds it to a conversation — and archives nothing, until it is approved, the words are
typed, or it starts over: "I no longer have my devices or my words" (§ 6.11), a request that
matures once no approved device has been used for a week (§ 3.12). A device that held
words of this account and finds them no longer the key in force is not pushed out: it keeps its
conversations and its own copy, saves nothing and decides nothing, under a banner that says what
happened — a generation set by a device it doesn't know, or a change none of the user's devices
made — and offers the way back: approved with a code or the new words ("It was me"), or a start
over from it once the password is changed ("It wasn't me"). Only words replaced from a device it
found approved (§ 6.12) send it to a reset page that waits the same way: then the user replaced
them, and it comes back with a code or the new words. A device's passphrase is stored locally, encrypted
under its AES-GCM key, for revealability in Settings → Devices.

A device says which generation it holds (`PUT /api/keys/devices/:device_id/history-key`), only for
the current one and from its own session, once it has named its device
(`PUT /api/sessions/current/device`, `identity-provider/specs/auth.md § 1`, "Sessions and
devices"); `GET /api/keys/devices` lists each device's `history_generation`: a device holds the
passphrase when that is the current generation.

### 3.7 History Archive Key (HAK)

Derived from the passphrase and its generation's salt via Argon2id
(`t=3, m=64 MiB, p=4, dkLen=32`). The password is the 24 words, lowercase, joined by single
spaces, as UTF-8 bytes. The salt is 16 random bytes, made by the device that sets the
generation and stored with it (`PUT /api/history/key`), so every device holding the passphrase
derives the same HAK. Each generation has its own salt, so its own HAK.

A generation is set from a session that has named its device, and records that device
(`set_by_device`): the account's other devices can tell which of them set it.

The device setting a generation also derives two values from its HAK, stored with it. The
server keeps them and hands them out; it never computes them.

- **The check value**: `HMAC-SHA256(key = HAK, message = "pinai/history-archive/check-v1")`, the
  message as ASCII bytes: 32 bytes. A device tells by it whether a passphrase is the current one:
  it derives the HAK from the words and the current salt, and compares. A wrong passphrase is told
  apart even when the archive is empty. The check value can't be used to brute-force the
  passphrase: the passphrase is 256 random bits, 2²⁵⁶ guesses, each an Argon2id derivation.
- **The approval public key**: the Ed25519 public key whose 32-byte seed is
  `HKDF-SHA256(ikm = HAK, info = "pinai/device-approval/v1")`, with no salt. Only the devices
  holding the passphrase have its private half; each of them checks the stored public half against
  its own derivation.

```mermaid
flowchart LR
    Words["24 words"] --> Argon["Argon2id"]
    Salt["the generation's salt"] --> Argon
    Argon --> HAK["HAK"]
    HAK -->|"HMAC-SHA256, pinai/history-archive/check-v1"| Check["check value"]
    HAK -->|"HKDF-SHA256, pinai/device-approval/v1 → Ed25519 seed"| Approval["approval public key"]
    HAK -->|"AES-256-GCM"| Entries["archive entries"]
```

### 3.8 Encrypted plaintext archive

Every decrypted MLS application message gets re-encrypted under HAK with AES-256-GCM (fresh
12-byte nonce per entry), its conversation and message ids bound as associated data (§ 7.3), and
batch-uploaded to the server, naming the generation it was sealed under. The server only sees
opaque ciphertext + nonces. A device with the current passphrase can paginate the archive and
decrypt every entry; a device without it sees only bytes. A restore files an entry only under the
ids it was sealed with: one the instance moved to another conversation or message fails to open.

**The archive only ever holds the current generation's entries:**

- An upload names its generation and is refused (`409 stale_history_key`) unless it is the
  current one — and while the account has none: a device that missed a new generation mixes no
  keys. It reads the key again (`GET /api/history/key`): its entries wait on the device, sealed
  under its own storage key, while it may still hold the current passphrase, and are dropped once
  it knows that the words it holds aren't the current ones — nothing is ever sealed under a
  generation it doesn't hold. A device that holds no words yet keeps its entries too: let in by a
  code (§ 3.10), it reads and sends before its share comes (§ 3.11), and saves them once it holds
  the words.
- A new generation erases the account's archive in the transaction that sets it. An upload under
  way either commits first and is erased with the rest, or is refused.
- Settings → Devices → Clear history backup (`DELETE /api/history/messages`) erases the entries
  only: the key and its generation stay, and every device goes on saving new messages under it.
  It erases under the generation it was decided on, checked under the key's row lock as an
  upload's is: a new generation set in between makes it `409 stale_history_key`, and what was
  saved under that one stays.

**Saving and clearing take an approved device** once the account has a history key (§ 3.12,
"What else takes an approved device"): the backup is what a device added later restores, and the
first entry stored under a message id is the one kept — one saved first from a session with only
the password would leave the user's devices' entries for that message stored nowhere. Each
decision reads the account's devices, approvals and generation together; the write then checks
the generation only, under the key's row lock — what that leaves to a device revoked in between
is in § 3.12, "Races". An upload's generation is checked before its device: a device that missed
a new generation is told `409 stale_history_key`, and reads the key again, before anything else.
An account with no history key has nothing archived, and its clear erases nothing, from any
session.

**A device saves once it is approved.** A device keeps its words, then approves itself with them —
the first device once generation 1 is set, words typed, a share from its partner, a start over, a
replacement — and saves nothing until that approval by the passphrase has landed and it has reported
the generation, stricter than the instance, which also takes a device approved by an approved
device: what it decrypts meanwhile waits on the device, sealed under its own storage key, 1000
entries at most, the oldest dropped. An approval that fails is tried again at the device's next
check of the key — at each start, as it moves through the app, and when its socket comes back. A
refusal (`403 approval_required`) keeps the batch, and the device sends nothing more until a check
of the key or a `device_approved` push, never on a timer; one landing while the refusal was on its
way leaves nothing held. A re-archive (§ 6.12) waits the same way, paused at its cursor with nothing
skipped, and starts again at each start and when the socket comes back. What waits goes out at the
next start when the app closes or reloads first.

**What was read before the words came is saved once more from the device's own copy**, by the web
and desktop apps, once a generation: the messages dated between the device's sign-in — or the
generation's first approval by the passphrase, whichever is later — and its own approval by the
passphrase, five minutes' slack each side. Versions that kept nothing before the words dropped
them. The rest of the copy is never sent again: the instance keeps no trace of a clear, and it
would undo one.

### 3.9 Approvals

The user's own devices decide which devices belong to the account. A device counts once another
device of the account approves it, or once the passphrase is typed on it. The instance stores and
lists the approvals and refuses malformed ones, but never decides whom to trust: each device checks
them itself. It reads their structure (§ 3.11) for what it does itself, never for what a device
decides: a key share, which it refuses to and from a device that isn't approved, and from a device
that didn't approve its recipient; revoking an approved device, starting the history over, and
the actions § 3.12 lists under "What else takes an approved device" — a backstop behind each
device's check, never one in its place.

**An approval** is an Ed25519 signature over the `PINAI-DEVICE-APPROVAL-v1` canonical bytes of
§ 7.2 — the account's actor URI, the approved device's id and its DRK —, made either:

- **by another device** of the account, with its DRK (`by: "device"`); or
- **by the passphrase**, with the current generation's approval key (§ 3.7), on the device the
  words are typed on (`by: "passphrase"`): the device approves itself.

It binds the approved device's DRK: a device whose DRK changes is no longer approved.

**What the instance checks** (`POST /api/keys/devices/:device_id/approvals`, § 5, "Approvals"),
before it stores the approval in `device_approvals`, one per approved device and approver:

- the calling session named its device (§ 5, "Key directory rules"), an unrevoked device of the
  account: the approver, or with the passphrase the device approved;
- a device approves another unrevoked device of the account that registered a DRK, never itself;
  the passphrase approves the session's own device, under the current generation only, which the
  request names;
- the signature verifies — Ed25519, strict, as every root-key signature here — under the
  approver's DRK or the generation's approval public key, over the bytes rebuilt from the approved
  device's DRK as held.

The write is checked again: an approval whose devices or generation changed meanwhile is decided
anew, so none outlives what it was checked on. A new approval pushes `device_approved { device_id }`
to the account's live sessions, which read the device list again.

**What drops them**, in the very write that leaves them unverifiable:

| Change | Approvals dropped |
|---|---|
| A device revoked (`POST /api/keys/devices/:device_id/revoke`) | Those it signed |
| A device's DRK rotated (`POST /api/keys/devices`, another DRK) | Its own, and those it signed |
| A new generation set (`PUT /api/history/key`) | Those by the passphrase under older generations |

**Who is approved** each device works out itself, from `GET /api/keys/devices` — each device's
`approvals`, beside its DRK — and the generation's approval public key from `GET /api/history/key`:

```mermaid
flowchart LR
    AK["approval key of the current generation<br/>(approval_public_key)"]
    A["device A's drk_public_key"]
    B["device B's drk_public_key"]
    AK -->|"approval by passphrase over PINAI-DEVICE-APPROVAL-v1"| A
    A -->|"approval by device over PINAI-DEVICE-APPROVAL-v1"| B
```

A device is approved when it carries an approval by the current approval key, or by an unrevoked
device that carries one: two links at most, each link matched by device id **and** root key. Its
chain JWKS → attestation → DRK must verify; its HPKE key matters only to sharing (§ 3.11), so a
device registered without one is announced and approved all the same. A list naming a device id
more than once is refused whole: the device decides nothing from it, and warns. A device holding the current passphrase approves
itself with the approval key, so its chain is one link from then on — and again whenever its own
DRK changes, which drops its approvals.

The stored approval public key is the instance's word until a device can check it, so two rules
keep the chain out of the instance's hands:

- **A device that doesn't hold the current passphrase** can't confirm the approval public key: until
  it holds the passphrase, it trusts only the devices it approved itself in a code handshake
  (§ 3.10), whose keys it took from the exchange, never from the list.
- **A device that holds it** derives the approval key itself (§ 3.7) and compares. When the stored
  approval public key differs, the instance changed it: the device trusts no approval made by that
  key, trusts no device it hasn't trusted already, and warns the user.

**What approval gates**, on each of the user's devices: adding a device to the conversations it
holds (§ 6.2), and the passphrase — a device shares it only with the devices it approved itself in
a code handshake, and accepts a share only from one of them (§ 3.11).

**Who acts on approval.** Only a device that holds the current passphrase, and whose own
derivation of the approval key matches the stored one, tells approved devices from others: it
alone adds a device, announces one, or commits one out on these grounds, and it reads the device
list again first — `device_approved` may arrive after a sibling's add. A device without it — a new
device before its share or its words, an old one refusing a newer generation — does none of
these. A device that acts:

- keeps every sibling it has found approved, by device id and root key (§ 8): a sibling whose root
  key changes is a new device, to approve again;
- announces, once per device, a device that appears with no approval after it began acting — the
  devices listed when it began acting (its first generation, the words typed or shared, a start
  over, a replacement) are its baseline, never announced as new —: "New device not approved:
  Chrome on Linux. Not you? Sign it out." — and keeps it waiting in Settings → Devices with "Not
  mine", which revokes it; the code field comes only while that device asks to be approved
  (§ 3.10): the code is the new device's to show, so one that asks nothing can't be approved from
  here until it is opened and asks;
- names, for each device it found approved, what approved it: a device whose approval of it is
  older than its own approval of that device — a handshake leaves one each way —, else the
  passphrase; what it counts by now, not necessarily what first brought it in.

**A reset the user didn't make.** Any device warns of a generation newer than the one it holds or
has seen, set by a device it hasn't approved or with no chain it can check — "Your history was
reset from a device you haven't approved." —, and of a stored approval public key that differs
from its own derivation, worded for an unknown change. When the user didn't start over, the
setter isn't theirs: it is never approved — approving it would hand it the account's
conversations and its new words —, and the way back is a start over from one of the user's own
devices (§ 6.11), the password changed first, or the thief starts over again. The setter is then
the only approved device: the user's start over is a request it is told of, and it matures once
the setter — signed out by the password change — has gone a week unused (§ 3.12, § 6.13). Such a
reset pushes none of the user's devices out of the app: each that held words stays, under a banner, in its
conversations, with its own copy, saving and deciding nothing until it holds the words in force. It still publishes KeyPackages,
so a conversation a contact opens from then on adds it, and the device that started over commits
it out there (§ 6.11).
After a start over, the devices listed when it was made are "from before": the new device shows
them so, with "Sign out" and the way back by a code, and names them as it shows the new words —
never as new devices. The device a "It wasn't me" refuses is never among them: it waits, named as
the one that reset the history and not the user's, with "Sign out" and no code. A device from
before that the user lost is still signed in, still holds the conversations it was in, and still
receives what is sent there, until it is signed out: the new device, in none of them, can't
commit it out, and only ending its sessions cuts it off.

**A device of the account met as a leaf.** The device list is the instance's: a device it leaves
out of it, or shows unapproved, can still be in a conversation someone else added the user to — a
DM a contact founds, a group that adds the user —, since contacts add every device the instance
attests (§ 6.5). So a device that acts checks every leaf of its own account it meets in a
conversation (§ 3.4) by its root key, not its device id alone — the instance can attest a root key
of its own under an approved device's id: a leaf whose credential's `drk_pub` the list doesn't show
for that device, or shows unapproved, is announced as above and committed out of the conversation
(an MLS Remove, § 6.8) — if the instance carries the commit. It has read what was sent there until
then.

**What a device never takes back from the list.** Each device keeps what it has seen (§ 8):

- **Generations only move forward.** A device never goes back to a generation older than the one
  it holds or has seen, whatever `GET /api/history/key` answers: it warns instead. Words give one
  generation only: the words it holds, matching a key served under another generation number,
  are refused the same way, and so is an account answering no key once one was seen.
- **A revocation is final.** A device remembers every revocation it saw; a device the list later
  shows unrevoked stays revoked for it — never added, never shared with, its approvals trusted for
  nothing.

### 3.10 The approval handshake

A new device is approved with a short code, over a request the instance relays between it and one
other device of the account. The instance carries the two devices' messages without reading them,
and never sees the code.

**What the two devices do.** The new device opens a request and shows a 6-digit code; the user
types it on a device of theirs that is approved. The two run SPAKE2 keyed by the code over the
request's messages, their device ids bound into it as its identities; once each has confirmed the
other knew the code, each sends the other its DRK and HPKE key sealed under keys of the exchange
(the bytes below). Each checks what it received against the device list — the device listed once,
unrevoked, with those very keys, its root chain verifying — and refuses the exchange otherwise. An
approval signs a device id and a DRK (§ 7.2), so each signs the other's as they came out of the
exchange, never as the device list shows them: the approved device's approval makes the new one
approved, and the new device's approval of the other is the one it trusts before it holds the
passphrase (§ 3.9). The answering device keeps the asking one as its handshake partner, then
approves it; the asking device approves the answering one only once the list shows that approval
of itself, verifying under the key the exchange gave — a refused asker approves nothing — and keeps
it as its partner (§ 8), that approval with it, which its leaves carry from then on (§ 3.4): the
partners are whom a share is sent by and taken from (§ 3.11). Should the instance list another key
for either device, the approval doesn't verify over it, and is refused. A wrong code fails the
exchange, and the device that finds it wrong ends the request.

**The rules both devices keep:**

- **The code** is 6 digits drawn uniformly at random by the device asking, a new one for each
  exchange: a device never runs a second exchange on a code, never shows one again, and the
  answering device never tries a code it already failed with. Without the code, the instance gets
  at most two guesses per code — a man in the middle runs one exchange against each side —, a
  one-in-five-hundred-thousand chance.
- **A guess costs the user an action.** A device opens a request — and shows a new code — while the
  user is on its "Another device" page, or when they ask for a new code. It opens the next one by
  itself only when no device answered the last and ten minutes passed on its own clock (the relay's
  `expires_at` is the instance's word); after an answer of any kind — a wrong code, a close, a
  message refused, an error —, the next code waits for the user's "New code". Each of the
  instance's guesses is then a code the user asked for or typed.
- **The answering device holds the current passphrase**, found the stored approval key to be
  its own derivation, and has said it holds that generation (`PUT …/history-key`) — what the new
  device checks of it in the list, so that it shares the passphrase with the new device right after (§ 3.11) —
  one that doesn't would leave the new device approved through it with no share coming. A device
  that found the approval key changed answers no request. After a start over the old device is
  the one asking, and the new device, which holds the new words, answers it (§ 6.11).
- **The messages' byte format** below is the clients'; the instance never parses it.

**The exchange's bytes.** SPAKE2 as RFC 9382 defines it, suite `SPAKE2-P256-SHA256-HKDF-HMAC`: its
M and N, A the device asking (it goes first, and uses M), B the device answering (N); shares as
uncompressed SEC1 points (65 bytes, on the curve), x and y drawn uniformly in [1, p), a shared point
at the identity refused.

- **w**, the code made memory-hard as the RFC asks: `OS2IP(Argon2id(password = the 6 ASCII digits,
  salt = "PINAI-APPROVAL-CODE-v1\n" ‖ request id, t = 2, m = 19 MiB, p = 1, 40 bytes)) mod p` —
  40 bytes, so the reduction is unbiased. Light enough for a phone: a guess is only ever online.
- **The identities** `idA` / `idB`: `<actor_uri>\n<device_id>` of each side, ids lowercased; the
  asking device takes the answering one's from the relay's `device_id` on its first message — a
  false one fails the confirmation.
- **The transcript and keys** as RFC 9382 § 3.3–3.4: `TT` with 8-byte little-endian lengths;
  `Ke ‖ Ka = SHA-256(TT)`; `KcA ‖ KcB = HKDF-SHA256(salt = empty, Ka, "ConfirmationKeys" ‖ AAD, 32)`,
  `AAD = "PINAI-DEVICE-APPROVAL-HANDSHAKE-v1\n" ‖ request id`; `cA` / `cB` = HMAC-SHA256 over `TT`,
  compared in constant time, A's sent first and B's only once A's verified.
- **The sealed keys**: each direction's key `HKDF-SHA256(salt = empty, Ke,
  "PINAI-DEVICE-APPROVAL-HANDSHAKE-v1 keys A->B" | "… B->A", 32)`, AES-256-GCM with a zero nonce —
  each key seals one message —, the message's 2-byte header as associated data, the DRK (32) then
  the HPKE key (32) as plaintext.
- **The messages**, each `0x01` (the version) ‖ its type ‖ its payload, at an exact length:

  | # | Type | From | Payload | Bytes |
  |---|---|---|---|---|
  | 1 | `0x01` share | A | A's share | 67 |
  | 2 | `0x02` share | B | B's share — binds the request | 67 |
  | 3 | `0x03` confirm | A | `cA` | 34 |
  | 4 | `0x04` confirm + keys | B | `cB` ‖ B's sealed keys, once `cA` verified | 114 |
  | 5 | `0x05` keys | A | A's sealed keys, once `cB` verified and B's keys checked | 82 |

  A message out of turn or of the wrong length, a share off the curve or a seal that doesn't open
  ends the exchange as tampered with; the device finding it ends the request and sends nothing
  more.

**The relay** (§ 5, "Approvals"):

```mermaid
stateDiagram-v2
    [*] --> Open: the device asking opens it
    Open --> Bound: the first message from another device
    Open --> Ended: closed, replaced by its device's next request, its device revoked, or 10 minutes on
    Bound --> Ended: closed by either side, replaced, either side revoked, or 10 minutes on
    Ended --> [*]: deleted an hour after it opened
```

Pushes go to the sessions of devices only: a session that named none can take no part.

- **Opening.** A session that named its device, which registered a DRK, opens a request for that
  device: open 10 minutes. A device has one open request — a new one closes the one before —, and an
  account opens 10 an hour at most (`429`), counted under the account's lock. The account's other
  devices get `approval_requested { request_id, device_id, display_name }` — the device's shown
  name (§ 5, "Key directory rules"): "Chrome on Android" —; a device coming online lists the open
  requests instead.
- **Binding.** Until another device posts, any device of the account may read or close the
  request. The first message from a device other than the one asking binds the request to it — a
  device with a DRK only (`409 no_root_key`), as answering ends in approving —, and the devices left
  out get `approval_closed { request_id }`: their prompt goes. From then on only the two of them
  post, read or close it, and any other device is refused (`409 approval_request_taken`), ended or
  not.
- **Messages** are opaque, 1 to 4096 bytes each, 12 a request at most
  (`409 approval_request_full`), numbered `seq` 1, 2, … in the order they arrive. A device reads
  those after a `seq` that are not its own. Each post pushes `approval_message { request_id, seq }`
  to the other side's sessions — every message the asking device posts before one answers, to
  every other device's.
- **Ending.** Either side closes the request (`DELETE`); it ends by itself 10 minutes after it
  opened, and when a device taking part in it is revoked. An ended request takes no message and no
  close (`410 approval_request_ended` rather than `404`, so a device tells a request that ended from
  one that never was), but its two sides still read it — the last message may come with the close.
  A close, a request replaced by its device's next one, or a revoke, pushes
  `approval_closed { request_id }` to both sides' sessions — every device's while nobody answers;
  an expiry pushes nothing, as each side holds `expires_at`. Requests are deleted an hour after
  they opened, when they no longer count against the limit, and are then unknown (`404`).

### 3.11 Key shares

The account's passphrase travels by itself from a device holding it to a device it approved with
the code: sealed for the recipient, signed by the sender, carried by the instance, which can't read
it. One sharing serves both directions — a new device approved with the code receives the words
from the device that approved it, and after a start over (§ 6.11) an old device receives the new
words from the new one.

**What a share is.** The sender seals the 24 words — written as a BIP-39 mnemonic is: lowercase,
separated by single spaces — with HPKE (RFC 9180) in base mode for the recipient's HPKE key
(§ 3.3), with the suite DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM:

- `info` = `pinai/history-key-share/v1`, as ASCII bytes;
- `aad` = the `PINAI-HISTORY-SHARE-v1` bytes of § 7.2: the account's actor URI, the sender's device
  id, the recipient's, and the generation;
- the output: `enc`, the 32-byte encapsulated key, and `ciphertext`, 1 to 1024 bytes.

Its DRK signs the `aad` followed by `enc` and `ciphertext`, as § 7.2 writes them: the share is
bound to the account, both devices and the generation, so the instance can neither move it to
another device nor replay it under another generation.

**Who shares with whom, and when.** Only a device that approved the recipient in a code
handshake (§ 3.10): the recipient approved it in return, and its handshake partners are the only
devices it trusts before it holds the passphrase.

- **A new device approved with the code**: the approving device — holding the current generation
  (it said so, § 3.6) and approved under it — shares right after the two devices' mutual approvals
  (§ 6.10).
- **After a start over**: the old device asks to be approved, the new device answers, and the new
  device shares the new passphrase with it once the two approved each other (§ 6.11).
- **A device approved by the 24 words** typed on it holds the passphrase, and needs no share.
- **A holder that didn't approve a device** never shares with it.

**The sender's rules.** A device holding the current generation shares with every one of the
devices it approved itself in a handshake that the device list shows unrevoked, not holding that
generation, and carrying its approval back — an approval of this device by that one, verifying
under the DRK the exchange gave: a recipient that never approved it back would refuse the share,
which would then hold the place of a good one, and does so on each refresh of the list and as soon as it comes to hold a new
generation: the instance keeps the first share and answers the others `204`, so sharing again is
harmless. It seals for the HPKE key the list shows for that device, once its chain verifies
(§ 3.3) from the DRK the exchange gave it — never the list's. Should the list show another DRK
for it, no HPKE key, one that DRK didn't sign, or an attestation that doesn't verify, it shares
nothing and warns, as for a changed approval key (§ 3.9); an issuer out of reach, or an
attestation that only expired, waits for the next refresh.

**What the instance checks** (`POST /api/history/key-shares`, § 5, "History backup"), each against
the directory as it stands:

- the calling session named its device (§ 5, "Key directory rules"): the sender, an unrevoked
  device of the account;
- the generation the request names is the current one — none set refuses every share;
- the sender, which has a DRK, holds that generation (its `history_generation`); the recipient is
  another unrevoked device of the account, with a DRK and an HPKE key, that doesn't;
- the sender approved the recipient: the recipient carries an approval by the sender's DRK
  (`by: "device"`) binding the root key it holds;
- both are **approved under the current generation**, by the stored approvals' structure: a device
  carrying an approval by the passphrase under that generation, or one by an unrevoked device that
  carries such an approval — two links at most, as § 3.9 says, each binding the root key its
  device holds. Their signatures were checked when stored;
- the signature verifies — Ed25519, strict — under the sender's DRK over the bytes of § 7.2.

The instance stores one share per recipient and generation, in `history_key_shares`: of two
devices that both approved the recipient sharing at once, the first one stored stays — the
recipient trusts either —, and the other is answered `204` too, nothing written. The write is
checked again under the locks it takes — both devices', every device the approvals it relied on
name, and those approvals —, so a share is never stored over devices or approvals that changed
meanwhile. An approval it relied on dropped later — by a revoke of a device in the chain, say —
doesn't delete it: only the changes below do. A new share pushes `history_key_ready { device_id }`
to the recipient device's sessions only.

**What deletes them**, in the very write that leaves them useless:

| Change | Shares deleted |
|---|---|
| A new generation set (`PUT /api/history/key`) | All of the account's |
| The recipient says it holds the generation (`PUT /api/keys/devices/:device_id/history-key`) | The one it was sent |
| A device revoked (`POST /api/keys/devices/:device_id/revoke`) | Those it sent, and the one it was sent |
| A device's DRK rotated (`POST /api/keys/devices`, another DRK) | Those it sent — they no longer verify —, and the one it was sent |
| A device's HPKE key replaced or cleared (`POST /api/keys/devices`) | The one it was sent — sealed for a key it no longer holds |

**Accepting one.** On `history_key_ready`, or whenever it lacks the passphrase — at each start,
and, while the app hasn't let it in yet and so has no socket, again and again on its waiting
page —, the recipient reads its share (`GET /api/history/key-shares`) and keeps the words only when every check holds:

1. the sender is one of the devices it approved itself in a code handshake, by the DRK the
   exchange gave it and never the list's (§ 3.9);
2. the signature verifies under that DRK over the bytes of § 7.2, rebuilt from the account's actor
   URI, the sender's device id, its own and the generation;
3. the seal opens under its HPKE private key, with the same `info` and the `aad` rebuilt the same
   way;
4. the words give the current generation's check value and approval public key (§ 3.7), derived
   from them and the generation's salt.

It then keeps the words with their generation, approves itself with the approval key, says it
holds the generation — which deletes the share — and restores the archive (§ 6.4). A share failing
a check is left unused, and the device warns, as for a changed approval key (§ 3.9). The instance
keeps the first share of a recipient and generation, so a bad one it stores stands in the way of
a good one until a report, a revoke, a DRK or HPKE key change, or a new generation deletes it: a
lying instance can hold the passphrase back this way — the user can still type the words —, never
hand over other words.

### 3.12 Start over requests

Setting the next generation erases the archive and makes the device that sets it the account's
root of trust (§ 3.6). From a device the account's devices haven't approved, that is all a
password thief needs. So such a device starts over only through a request every approved device
hears of and may cancel, and only once none of them is in use — the registration lock of Signal,
for the history. A device approved under the current generation replaces the words at once
(§ 6.12); a device that lost everything waits a week.

**Approved** is the structural rule of § 3.11: approved under the current generation by the stored
approvals' structure (`domain::e2ee::approval_chain`) — an approval by that generation's approval
key, or by an unrevoked device carrying one, two links at most, each binding the root key its
device holds —, and unrevoked. `domain::e2ee::DeviceTrust` holds the account's devices, approvals
and generation, read together, and answers it; the instance's backstop, never a device's own
check (§ 3.9).

**Asking** (`POST /api/history/start-over`): a session that named its device, unrevoked, with a
DRK — the generation it sets records that device, and its new words approve it. The account has a
history key (`409 no_history_key`: the first generation needs no request), and the device isn't
approved under it (`409 already_approved`: it replaces the words itself). One request is open an
account: the device asking again gets its own back (`200`), another device is refused
(`409 start_over_pending`). An account opens 3 a day (`429 too_many_requests`): each one tells
every approved device. Counted, and the one open checked, under the account's lock. No recent
password: asking erases nothing — finishing does, and asks it.

**When it matures**, computed at each read and never stored, from the sessions of the devices
approved under the generation it would replace:

```
ready_at = max(created_at, the latest last_used_at of a session of any approved device) + 7 days
ready_at = created_at                     when no device is approved under that generation
```

A session's use is its sign-in, a code exchange or a refresh (`identity-provider/specs/auth.md
§ 1`, "Sessions") — an app left open refreshes its token every hour —, and it counts signed out
since or not. Each use of an approved device pushes the request a week further.

> A request opens on Monday at 10:00. The laptop, approved, refreshed its token at 9:40 — ready
> next Monday at 10:00. The user opens the laptop on Wednesday at 18:00 — next Wednesday at 18:00.
> The laptop is never used again: on that Wednesday the device asking sets the next generation,
> its password typed in the last 10 minutes.

**Setting the next generation** (`PUT /api/history/key`, generation n + 1 with n ≥ 1), checked in
this order — `domain::e2ee::may_set_history_key`, then `may_replace_history_key`:

1. a session that named its device (`403 device_required`);
2. a password typed in the last 10 minutes (`401 insufficient_user_authentication`);
3. the very key held already: a retry, `204`, nothing written;
4. the generation right after the current one (`409 history_key_conflict`);
5. the setter approved under n: written at once, a replacement of the words (§ 6.12);
6. otherwise the setter's own open request for n — none is `403 start_over_required`, one not
   matured `403 start_over_not_ready` with its `ready_at`;
7. written, the request used in the same write.

Generation 1 takes none of 2, 5 and 6. Checks 3 to 7 are made by the write itself, under the
history key's lock, on the devices, approvals, request and sessions as they stand then: a setter
revoked meanwhile, or whose approver was, writes nothing. The write ends every open request of the
account: used by its own device, superseded by any other write.

```mermaid
stateDiagram-v2
    [*] --> Open: a device not approved asks
    Open --> Open: an approved device is used — ready a week later
    Open --> Used: matured, its device sets the next generation
    Open --> Cancelled: an approved device cancels it
    Open --> Withdrawn: its device withdraws it
    Open --> Approved: its device is approved under the generation, by a code or the words
    Open --> Revoked: its device is revoked
    Open --> Superseded: an approved device replaces the words
    Used --> [*]: deleted a week after it ended
    Cancelled --> [*]
    Withdrawn --> [*]
    Approved --> [*]
    Revoked --> [*]
    Superseded --> [*]
```

**A request stays open** until it is used, cancelled, withdrawn, superseded, revoked or its device
approved — it never expires. Every approved device reads the account's open request
(`GET /api/history/start-over`) at each load, and shows it until someone resolves it.

**Ending it** (`DELETE /api/history/start-over/:id`): a session whose device is approved under the
generation it would replace cancels it, with no recent password — "Cancel — it wasn't me" must take
one tap —; the device asking withdraws it; any other device is refused (`403 approval_required`).
The end is decided again under the request's lock, so a device revoked or no longer approved
meanwhile ends nothing. An approval that makes the device asking approved under that generation —
a code typed on an approved device, or its own words — ends its request in the same write
(`approved`): it needs none any more. A revoke of the device asking cancels it (`revoked`). One
that ended is `410 start_over_ended` until it is deleted, a week after it ended
(`api::background::sweep_start_over_requests`) — past the day it counts against the limit.

**Reading it** (`GET /api/history/start-over`): the account's open request, for the device asking
and the approved devices — `403 approval_required` for any other device while one is open, even
one with an ended request of its own; with none open, the device's own latest request with how it
ended, until it is deleted — so it learns the outcome after a reload —, else `404`. The answer is
`{ id, device_id, display_name, created_at, ready_at, ended }`, `ended` being
`{ reason, at }` — `reason` one of `cancelled`, `withdrawn`, `used`, `superseded`, `revoked`,
`approved` — or `null` while open.

**Pushes**, to the sessions of devices only — a session that named none hears none, and a device
whose sessions are all signed out hears nothing, and reads the request at its next load:

- `start_over_requested { request_id, device_id, display_name, ready_at }` to the approved
  devices' sessions as the request opens;
- `start_over_cancelled { request_id, reason }` to the sessions of the device asking and of the
  approved devices when it ends unused — cancelled, withdrawn, its device approved or revoked, or
  superseded —: the asker learns how, and the other approved devices' prompts go.

**What the devices show.**

- **The device asking.** "Erase and start over" asks — the device registered and named first — and
  erases nothing. While its request is open, the device shows when it may finish, `ready_at` in the
  reader's own words, read again as the screen opens, when the page comes back to the foreground,
  every 5 minutes, and at `ready_at`: nothing is pushed when a use moves it. A request ready as it
  opens — no approved device to wait for — goes straight on; a matured one offers "Finish starting
  over": the start over of § 6.11, the password typed in the last 10 minutes asked first.
  `start_over_not_ready` says when it may finish, and the device waits until that date has passed
  on its own clock, as far ahead of the instance's as the access token shows it, or a read moves
  the date: a press the refusal answered sends nothing. `start_over_required` offers asking again.
  How its latest request ended is read the same way, after a reload too: cancelled — said plainly,
  and it may ask again; after "It wasn't me", whoever holds the device that reset the history has
  the password, so it is changed first —; superseded — said, and the device goes where its own
  check sends it —; approved — the same, said only while seen open —; withdrawn, used or revoked —
  nothing to say. `already_approved` or `no_history_key` on asking: it sets the next generation
  itself. `start_over_pending`, or `403 approval_required` on reading: another device asked first —
  explained, never asked again by itself. While it waits, a device the user still holds is the
  better way: approving this one with a code keeps the history, and ends the request. After
  "It wasn't me", the password comes first: the device that reset the history is the approved one,
  and as long as its holder uses it, the request never matures and may be cancelled.
- **The devices the instance shows the request to** — those approved under its generation, the
  ones it lets cancel (above) — read it at each load, on `start_over_requested` and when their
  socket comes back, and show it whatever they last found of themselves: a stale check must never
  hide the warning. "Someone asked to start your history over from <device>", what a week unused
  would let it do — erase the history backup and set new words —, then "Cancel — it wasn't me" (no
  password; then that the request is cancelled but may be asked again, and how to change the
  password, the way the instance gives one: `identity-provider/specs/auth.md § 7`, "Changing the
  password"), "It's me — approve with a code instead" on a device that can answer a code
  (§ 3.10), or "Not now", until the next load or a new request's push. `start_over_cancelled`
  closes it.
- **A device the instance doesn't count approved** withholds "Revoke", in Settings → Devices, on
  each device it counts approved — the instance's own rule (§ 3.12), the approvals verified under
  the approval key it stores: what it refuses, never a trust decision —, saying why. It withholds
  "Clear history backup" and "Sign out other devices" too, saying that only an approved device
  does either, and that what signs every device out is a new password, the way the instance gives
  one (`identity-provider/specs/auth.md § 7`, "Changing the password"). A device not approved by
  its own last check explains, instead of offering it, that only an approved device turns the
  second factor on; one that can't tell lets the instance decide. A `403 approval_required` on
  any of these is answered in the same words, and the device reads the list and the instance's
  count again, so the action stays withheld.

**Revoking an approved device** (`POST /api/keys/devices/:device_id/revoke`) takes a session whose
device is approved under the current generation (`403 approval_required`): a device nobody
approved revokes only devices nobody approved, and itself. An account with no history key has no
approved device, and any of its devices revokes any other. The recent password still applies.
`domain::e2ee::may_revoke` decides it on the account's devices, approvals and generation as they
stand under the devices' row locks.

**Renaming a device** (`PUT /api/keys/devices/:device_id/name`) follows the same rule —
`domain::e2ee::may_rename` is `may_revoke` —, decided the same way under the same locks, without
the recent password: an approved device is renamed only from an approved device, any device
names itself, and a device nobody approved renames only devices nobody approved. The user tells
their devices apart by name, so a password alone renames nothing they trust (§ 2).

**What else takes an approved device.** Once the account has a history key, these actions, which
a password alone would turn against the user's devices, take a session whose device is approved
under the current generation, by one rule, `domain::e2ee::may_act_beyond_the_password`:

- turning the second factor on (`identity-provider/specs/auth.md § 3`), which would lock the
  user's devices out of their next sign-in;
- saving to the history backup or clearing it (§ 3.8), which a device added later restores from;
- signing the other devices out (`identity-provider/specs/auth.md § 1`, "Sessions and devices");
- a device committing itself into a conversation's MLS group — an external commit (§ 5, "Delivery
  Service rules") —, which would let someone with the password alone read the user's
  conversations from then on.

A device not approved, or a session that named none, is refused `403 approval_required` "This
takes a device approved under the current history key", and nothing is done. What each checks
before is its own: the recent password the second factor, the clear and the sign-out ask; an
upload's generation (§ 3.8); a session that named its device, the external commit
(`403 device_required`). An account with no history key has no approved device: any session
turns the second factor on, clears the backup and signs the others out, any session naming its
device commits it into a group; an upload is answered as § 3.8 says. Without an approved device at hand, what signs every device out is a new password,
the way the instance gives one (`identity-provider/specs/auth.md § 7`, "Changing the password").

**What it holds against.** A thief with the password asks: the user's devices are told, and one tap
cancels it; while the user uses any approved device, it never matures. Revoking or renaming the
approved devices first is refused. Speaking as an approved device is too: naming a device on a
session takes its root key's signature over that session, and so does giving it another root key
(`identity-provider/specs/auth.md § 1`, "Sessions and devices"). So are turning the second
factor on, saving to the backup or clearing it, signing the other devices out, and joining the
user's conversations by itself (above). A
device signed out keeps its last uses, and the user signing in again on it uses it. What it
doesn't hold against: an account none of whose approved devices is used for 7 days, and the
instance, which keeps this rule and could set a generation or revoke a device as it likes (§ 2)
— its own reset is still caught by the devices (§ 3.9).

**Races.** Every write takes the rows it decides on in one order — the history key's row, the
devices', the account's, then the request's —, so these queue:

- **A cancel and the write it would stop.** The write takes the request's row and decides on it;
  a cancel either ends it first — the write is refused, `start_over_required` — or finds it used
  (`410`).
- **A request maturing as an approved device is used.** The write reads the sessions' last uses
  again under the key's lock: a use committed before that read counts, and the write is refused
  (`start_over_not_ready`); one committed after it follows the write. A sign-in that names an
  approved device, a code exchange and a refresh all count the same way.
- **Two requests at once.** Decided one after the other under the account's lock, and one open
  request an account is a unique index too: one opens, the other is `409` — or, from the same
  device, answered with it.
- **A revoke and a request.** A request opens under its device's share lock while the device is
  unrevoked, and a revoke takes the row first: the revoke cancels a request opened before it, and
  one asked after it is refused. A revoke racing the write a matured request allows lets one
  through: the request is cancelled and the write refused, or the write lands and the revoke finds
  no request.
- **A rename and an approval or a revoke.** A rename takes the rows of the device it renames and
  of its session's device as a revoke takes them: an approval or a revoke of either, under way,
  lands first and the rename is decided on what it left; one asked after waits for the rename.
- **A revoke and a replacement.** The revoke reads the generation under its share lock, the
  replacement writes it: an approved device revoked as it replaces the words either writes first,
  or is no longer approved when its write decides, and writes nothing.
- **A clear and a replacement.** The clear reads the generation under its share lock, as an
  upload does, the replacement writes it: a clear decided under the replaced generation either
  erases first — the replacement then finds nothing left — or finds the new generation and is
  `409 stale_history_key`, what was saved under it kept. The clear locks no device: one revoked
  after the clear was decided still erases, as it would have a moment earlier.
- **An upload and a revoke.** The upload is decided on the devices and approvals as read, and its
  write takes the generation's share lock only: a device revoked after its upload was decided — or
  no longer approved, its approver revoked — still saves that batch, as it would have a moment
  earlier, and its next upload is refused. A revoke erases nothing of the archive either way.
- **A sign-out and the sessions it ends.** It is decided on the devices and approvals as read,
  then ends the account's sessions as they stand under the account's lock: a session opened in
  between — a sign-in elsewhere — ends with the others, as it would have a moment later, and a
  device revoked in between, approved when the sign-out was decided, still signs the others out.

---

## 4. Schema

```
users                    — local accounts (actor_uri, inbox_url, display_name,
                            username + NanoID suffix, avatar_url, pronouns, bio)
remote_actors            — cache of federated users (inbox_url, avatar_url, TTL)
conversations            — kind: dm | group, name
conversation_members     — actor_uri, joined_at, left_at
direct_messages          — sender_actor_uri, mls_ciphertext, activity_uri,
                            reply_to_id, federation_status (server stores
                            ciphertext, never sees plaintext)

user_devices             — per-device row, one per (user_id, device_id):
                            display_name (the automatic name), kind (laptop |
                            phone | tablet | unknown), client (app | browser |
                            unknown), chosen_name TEXT NULL (the name the user
                            gave it, 1–50 characters, shown over display_name;
                            NULL gives the automatic name back),
                            paired_at, last_seen_at, revoked_at,
                            drk_public_key BYTEA, attestation_signature BYTEA,
                            attestation_kid TEXT, attestation_issued_at,
                            attestation_expires_at (whole seconds, as signed),
                            hpke_public_key BYTEA, hpke_key_signature BYTEA
                            (both or neither, and only with a drk_public_key),
                            history_generation INTEGER NULL (the history key's
                            generation the device says it holds)
key_packages             — single-use stash (per-device, expires_at, consumed_at)
history_keys             — the account's history key, one row per account, none
                            until its first device sets one: generation INTEGER
                            (> 0), salt BYTEA (16), check_value BYTEA (32),
                            approval_public_key BYTEA (32), set_at,
                            set_by_device (the device whose session set it)
device_approvals         — one per (device_id, approver): device_id, drk_public_key
                            BYTEA (32, the root key it binds), approver_device_id
                            (another device's DRK signed) or generation (that
                            generation's approval key signed) — exactly one —,
                            signature BYTEA (64), created_at. Dropped with the
                            approver's revocation, a DRK rotation (the device's
                            and those it signed), and older generations'
                            passphrase approvals when a new one is set
approval_requests        — id, user_id, device_id (asking), approver_device_id
                            (the first other device to post, NULL until then),
                            created_at, expires_at (+ 10 min), closed_at; one not
                            closed per device; deleted an hour after created_at
approval_messages        — PRIMARY KEY (request_id, seq); device_id (the poster),
                            body BYTEA (1–4096, opaque), created_at
history_messages         — PRIMARY KEY (user_id, id);
                            conversation_id, ciphertext BYTEA, nonce BYTEA,
                            client_message_id, created_at.
                            Server-opaque; idempotent upserts via
                            ON CONFLICT DO NOTHING. Only the current
                            generation's entries.
history_key_shares       — PRIMARY KEY (recipient_device_id, generation): one a
                            recipient and generation, the first stored; user_id,
                            sender_device_id, enc BYTEA (32), ciphertext BYTEA
                            (1–1024), signature BYTEA (64, the sender's DRK),
                            created_at. Server-opaque. Deleted by a new
                            generation, the recipient's report, a revoke of
                            either device, a DRK rotation of either, and a new
                            HPKE key of the recipient
start_over_requests      — id, user_id, device_id (asking), generation (the one it
                            would replace), created_at, ended_at, ended_reason
                            (cancelled | withdrawn | used | superseded | revoked
                            | approved); one open an account; when it matures is
                            computed at each read, never stored; deleted a week
                            after ended_at

mls_commits              — per-conversation commit log
                            UNIQUE (conversation_id, epoch)
mls_group_infos          — PRIMARY KEY conversation_id: the group's newest
                            GroupInfo — epoch, group_info BYTEA (opaque),
                            updated_at; replaced only by a later epoch's, from a
                            commit stored here
mls_welcomes             — outbound queue for offline device adds
                            (recipient_user_id, recipient_device_id)
```

---

## 5. Endpoints

All Bearer-auth except where noted. Cross-IdP paths use HTTP Signatures — see
`specs/06-federation-authentication.md`.

### Key directory

| Endpoint | Description |
|---|---|
| `POST /api/keys/devices` | Register/renew/rotate the caller's DRK attestation: `{ device_id, drk_public_key, hpke_public_key?, hpke_key_signature?, label? }`, keys and signature in standard base64. Idempotent on `(device_id, drk_public_key)`. The device's HPKE key comes with the DRK's signature over its canonical bytes, both or neither (§ 3.3). A session that declared its device (`PUT /api/sessions/current/device`) registers that device only; a session that named none registers a new device, or the same root key again, and another root key only from a session that named that very device (`403 device_required`, "Key directory rules"). `label` `{ name, kind, client }` names the device, else its `User-Agent` does ("Key directory rules"). First-time mint emits a `DeviceJoined` WS event to the user's other live sessions, and a push notice to the approved devices' phones should the device still wait two minutes on (`identity-provider/specs/push.md § 2`); a rotation drops, in the same write, the device's approvals and those it signed (§ 3.9), and the key shares it sent or was sent; a new HPKE key, or one cleared, the share it was sent (§ 3.11). Returns the signature, kid, issued_at, expires_at, and the canonical bytes the IdP signed so the client can re-verify locally |
| `GET /api/keys/devices` | List the caller's devices, each by its shown name: `display_name` — `chosen_name` when set, else `automatic_name` —, with `automatic_name`, `chosen_name` (`null` when none), `kind` and `client` (`app`, `browser` or `unknown`; "Key directory rules"); with their attestation expiry (the client uses this to schedule silent renewals), and whether each is signed in: `signed_in`, `last_active_at`. With each device, what another device needs to verify its keys itself (§ 3.3): `drk_public_key`, `attestation_signature`, `attestation_kid`, `attestation_expires_at` — the text the attestation signed —, `hpke_public_key`, `hpke_key_signature`; `null` where the device has registered no DRK, or no HPKE key. And `history_generation`, the history key's generation the device says it holds (§ 3.6), `null` until it says: the client compares it with the current generation. And `approvals`, oldest first, those binding the device's `drk_public_key` (§ 3.9): `{ by: "device", device_id, signature, created_at }` — `device_id` the approver — or `{ by: "passphrase", generation, signature, created_at }`, the signature in standard base64 |
| `PUT /api/keys/devices/:device_id/history-key` | `{ generation }`: the device says it holds that generation of the account's history key (§ 3.6). Only from the device's own session: one that has named this very device (`403 device_required` when it named none, `403 device_mismatch` when another; below). The current generation only (`409 stale_history_key`, none set yet included, checked again as it is written); an unrevoked device of the caller's only (`403` revoked, `404` another account's or unknown). The key share the device was sent is deleted in the same write (§ 3.11). `204` |
| `POST /api/keys/devices/:device_id/revoke` | Sets the directory-level revocation flag, clears the device's HPKE key, drops the approvals it signed (§ 3.9), deletes the key shares it sent or was sent (§ 3.11) and its push registration (`identity-provider/specs/push.md § 1`), closes the approval requests it asks or answers (§ 3.10, `approval_closed` to the other side) and cancels its start over request (§ 3.12, `start_over_cancelled`) in one write, then signs the device out — its sessions end, a web app's with the browser session it signed in through and that browser's other web apps (`identity-provider/specs/auth.md § 1`, "Sessions and devices"); the MLS Remove commits follow. Takes a password typed in the last 10 minutes (`identity-provider/specs/auth.md § 1`, "Sensitive actions"). A device approved under the current generation only from a session whose device is approved too (`403 approval_required`): a device nobody approved revokes only devices nobody approved, and itself; an account with no history key, any of its devices (§ 3.12). Idempotent; `404` for a device that is not the caller's |
| `PUT /api/keys/devices/:device_id/name` | `{ name }`, the key required (axum's `422` without it): the name the user gives one of their devices, shown over its automatic one ("Key directory rules"). `null`, a name empty once trimmed, or the device's automatic name itself gives the automatic name back; any other is a name people read of 1–50 characters (`identity-provider/specs/identity.md § 5`, "Names people read"), as an automatic name is of 100 (`400` naming the rule: `name: at most 50 characters`). No recent password: a name is no sensitive action. Revoke's rule (§ 3.12), `403 approval_required`. `404` for a device that is not the caller's, `403` for a revoked one. Nothing is pushed: the other devices show it when they read the list again. `204` |
| `POST /api/keys/packages` | Upload a batch of KeyPackages for one of the caller's devices: `{ device_id, packages, label? }`, `label` naming the device as a registration's does ("Key directory rules") — refused whole (`400`) when a package is empty or not base64, or would take the device past the cap. An `expires_at` already past or beyond the lifetime (`E2EE_KEYPACKAGE_LIFETIME_SECS`) is the device's clock being off, not a bad package: the IdP stores it as now + the lifetime, by its own clock |
| `POST /api/keys/packages/claim` | Atomically reserve one KeyPackage for `actor_uri` — of `device_id`, or of any device with some left. Bearer or HTTP-Sig (peer IdPs); for remote `actor_uri` the local IdP proxies to the target IdP via HTTP-Sig |
| `POST /api/keys/packages/claim/devices` | One KeyPackage of each of `actor_uri`'s unrevoked devices that has any, as `{ claims: [...] }` — a contact's first add brings all their devices in (§ 6.5). Asked, proxied, limited and refused as a single claim is; none at all → 409 |
| `GET /api/keys/packages/status` | Per-device available counts + `needs_refill` flag |

#### Key directory rules

- **A device id is its first account's.** Device ids are not secret — a claim returns one — so
  registering or uploading for a device id another account holds is refused with `409`, and
  leaves that device untouched.
- **A session is limited to the device it declared.** Once a session names its device
  (`identity-provider/specs/auth.md § 1`, "Sessions and devices"), registering any other device
  id from it — attested or not, new or not —, or saying another device holds the history key, is
  refused with `403 device_mismatch` "This session signed in another device", and changes
  nothing: a stolen token can't take a device over.
- **A session speaks only for a device whose key it holds.** Naming a device on a session takes
  that device's root key's signature over the session (`identity-provider/specs/auth.md § 1`,
  "Sessions and devices"): a password alone names none. A session that names no device yet
  registers a device id the account doesn't have yet, or the same root key again for one it has
  — a renewal: only the expiry moves, and an HPKE key it brings still carries that root key's
  signature —; another root key for a device already registered, which drops its approvals,
  takes a session that named that very device (`403 device_required`,
  `domain::e2ee::Registration::may_come_from`). Such a session neither sets the history key nor
  says a device holds it, approves a device, takes part in an approval request, shares the
  passphrase, reads a share nor asks to start over: `403 device_required` "Name this session's
  device first"; and, being no approved device, it revokes none and turns no second factor on
  (§ 3.12). A device whose proof is refused (`403 device_proof_invalid`) registers again, the same
  keys, and names itself once more; a second refusal stands.
- **A device's HPKE key is its DRK's.** A registration bringing one is refused (`400`) when only
  one of `hpke_public_key` and `hpke_key_signature` is sent, or when the DRK sent with it doesn't
  verify the signature over the key's canonical bytes for this device of this account; nothing is
  stored then. What a registration does to the key held follows § 3.3.
- **A device names itself.** A registration or a KeyPackage upload may bring `label:
  { name, kind, client }`, which the client composes from what only it can read — the phone's
  model, Windows 11, the computer's model and name: `name` a name people read of 1–100
  characters (`identity-provider/specs/identity.md § 5`, "Names people read": trimmed, not blank,
  no control nor invisible character); `kind` `laptop`, `phone`, `tablet` or `unknown`; `client`
  `app` or `browser`. A label whose name, kind or client breaks its rule is refused (`400`, naming the
  rule: `label.client: app or browser`), nothing stored. A request without one is named from its
  `User-Agent` — "Chrome on Linux"; `client` `app` when it says `Electron/`, `browser` when it
  names a browser, else `unknown`. A device not recorded yet takes the label its request comes
  with, from any session of the owner's. A device recorded already has its automatic name, kind
  and client replaced only by a request from a session that named that very device — a password
  alone changes no device's automatic name, as it speaks for none: a renewal takes any session,
  and device ids are listed —; from that session, a label the client composed replaces them at
  each request — the name follows the device —, and one read from the `User-Agent` only a device
  recorded unnamed ("Web client"), never one named already (`domain::e2ee::BroughtLabel::write`).
  From any other session the label held stays as it is. Wherever a device is named — the devices
  list, `approval_requested` and the approval requests, `start_over_requested` and the start
  over request — it is by its shown name: the name its user gave it (`chosen_name`), else the
  automatic one (`Device::shown_name`).
- **The user names a device.** A device has two names: the automatic one, which it gives itself
  (above) and which is its own claim, as its `User-Agent` was; and the one its user chose
  (`PUT /api/keys/devices/:device_id/name`), `null` until then, shown over it. Clearing the
  chosen name gives the automatic one back, and so does choosing the automatic name itself —
  compared with the one held as the write reads it (`Device::chosen_name_after`) —, so the names
  the device gives itself later show; a new automatic name never replaces a chosen one. Revoke's
  rule (§ 3.12), `403 approval_required`. A revoked device keeps the name it had (`403`).
- **A revoked device is out of the directory.** Its KeyPackages are never claimed, and it can
  neither upload more nor renew its attestation (`403`) — a renewal would hand a stolen device
  another year.
- **Claims** are limited per requester (a local user, or a peer instance by its signing key): 60
  at once, then one a second (`429`). A local user's claim for a remote account is signed as that
  user and sent to the account's instance, whose refusals come back as they are: `404` no such
  account, `403` the claimer kept out, `409` no KeyPackage left, `429` rate-limited. An instance
  that fails to answer is `502`, as is one whose name resolves inside this instance's network; one
  at an address the peer request policy refuses as written — an IP literal in private space, a
  scheme it doesn't take — is `403` "That address can't be reached from this instance", naming
  nothing it resolved (`specs/06-federation-authentication.md` "Peer request policy"). A peer's
  own claim must name an account of this instance (`400`) — peers never relay through another
  instance.
- **A claim tells the owner to refill** when it leaves one of their devices at the refill
  threshold, or finds no package left: `key_packages_low` to their live sessions (§ 3.5).
- **A claim is how someone adds a device to a group**, so it follows who may add the account
  (`identity-provider/specs/social.md § 2`): a claimer the account doesn't admit —
  a block or its contact setting — is refused with `403 Can't add this person` before a package is
  taken. One's own packages are always claimable.

| Claim answer | Meaning |
|---|---|
| `200` | `{ key_package, device_id, expires_at, remaining_count, needs_refill }` — the Welcome targets `device_id` |
| `403` | The account doesn't admit the claimer (`Can't add this person`), or its instance is at an address the peer request policy refuses as written — an IP literal in private space, a scheme it doesn't take (`That address can't be reached from this instance`) |
| `404` | No such account |
| `409` | The account has no KeyPackage left on any unrevoked device |
| `429` | Too many claims from this requester, or the account's instance is rate-limiting this one |
| `502` | The account's instance did not answer, or its name resolves inside this instance's network |

### Approvals

The approvals of § 3.9 and the relay of § 3.10. Every route takes a session that named its device,
an unrevoked device of the account (`403 device_required` otherwise; `403` revoked).

| Endpoint | Description |
|---|---|
| `POST /api/keys/devices/:device_id/approvals` | `{ by: "device", signature }`: the session's device approves `device_id`, another unrevoked device of the account with a DRK; the signature its DRK's. `{ by: "passphrase", generation, signature }`: the session's own device approved by the passphrase, `generation` the current one, the signature its approval key's. The signature — 64 bytes, standard base64 — is over the `PINAI-DEVICE-APPROVAL-v1` bytes of § 7.2 for `device_id`'s DRK as held. `204`, and the same approval again `204`; only a new one pushes `device_approved` to the account's sessions |
| `POST /api/keys/devices/approval-requests` | No body. The session's device, which registered a DRK, asks to be approved: `201 { id, expires_at }`, open 10 minutes; its open request closed. 10 an account an hour. Pushes `approval_requested { request_id, device_id, display_name }` to the account's other devices' sessions, and a push notice to the approved ones' phones (`identity-provider/specs/push.md § 2`) |
| `GET /api/keys/devices/approval-requests` | The account's open requests, oldest first: `{ requests: [{ id, device_id, display_name, approver_device_id, created_at, expires_at }] }` — `device_id` the device asking, `approver_device_id` the one answering, `null` until one posts |
| `POST /api/keys/devices/approval-requests/:id/messages` | `{ body }`: 1 to 4096 bytes, standard base64, opaque. `201 { seq }`. The first from another device than the one asking — one with a DRK — binds the request to it (§ 3.10), and pushes `approval_closed` to the devices left out; 12 a request. Pushes `approval_message { request_id, seq }` to the other side's sessions |
| `GET /api/keys/devices/approval-requests/:id/messages?after=<seq>` | The messages after `after` (0 when left out), but the caller's own, in order: `{ messages: [{ seq, device_id, body, created_at }] }`, `device_id` the poster. The two sides read it until it is deleted, ended or not; any other device while it is open and nobody answers |
| `DELETE /api/keys/devices/approval-requests/:id` | Either side ends the request — while nobody answers, any device: `204`. Pushes `approval_closed { request_id }` to both sides' sessions — every device's while nobody answers |

| Refusal | Status | `error` |
|---|---|---|
| A body not as described: `by` neither `device` nor `passphrase`, `generation` missing with `passphrase` or sent with `device`, a signature or message body malformed, `after` negative | `400` | `invalid_request` |
| A signature that doesn't verify | `400` | `invalid_request`, "signature does not verify over the device's root key" |
| A device approving itself by device | `400` | `invalid_request` |
| A session that named no device | `403` | `device_required` |
| The passphrase approving another device than the session's | `403` | `device_mismatch` |
| A revoked device, approving or approved | `403` | `access_denied` |
| Approving a device not the account's, or unknown | `404` | `not_found` |
| A request not the account's, unknown, or deleted | `404` | `not_found` |
| A device with no DRK, approving, approved, asking or answering | `409` | `no_root_key` |
| The passphrase under another generation than the current one, or none set | `409` | `stale_history_key` |
| A third device posting to, reading or closing a request another answers — before any other refusal, ended or not | `409` | `approval_request_taken` |
| A request holding its 12 messages | `409` | `approval_request_full` |
| A request closed or past its 10 minutes — posted to or closed, or read by a device that isn't one of its sides (a third device on an answered one gets the `409` above) | `410` | `approval_request_ended` |
| An 11th request within the hour | `429` | `too_many_requests` |

### MLS Delivery Service

| Endpoint | Description |
|---|---|
| `POST /api/mls/groups/:conversation_id/commits` | `{ epoch, commit_blob, group_info }`, the blobs in standard base64, neither empty (`400`): `group_info` the GroupInfo of the epoch the commit opens, `epoch`. Only a commit a client makes — a member's or an external one, below — else `400`. Append an MLS Commit at the next epoch, keep its GroupInfo, then push the commit to every member — the proposer's own sessions included — and send it with its GroupInfo to the members' instances, a group's with its roster so it lands there even ahead of the Welcome (`identity-provider/specs/groups.md § 7`). `409` on epoch race carries the winning commit; `409` for any other epoch than the next carries `next_epoch`. An external commit — a device committing itself in — only from a session that named its device (`403 device_required`), approved under the current history key (`403 approval_required`) |
| `GET /api/mls/groups/:conversation_id/commits?since=<epoch>` | Catch-up: the commits after `since`, in epoch order, 256 a page with `has_more` |
| `GET /api/mls/groups/:conversation_id/group-info` | Active members only. The group's newest GroupInfo, `{ epoch, group_info }` (standard base64): what a device of the account with none of its devices left in the group joins it by. `404` when none is held — the conversation has no group yet |
| `GET /api/mls/welcomes?device_id=<uuid>` | Atomically claim every pending Welcome targeted at the calling device |
| `POST /api/mls/welcomes` | Hand a Welcome bundle to the sender's IdP. The IdP routes off `recipient_actor_uri`: local → row + WS push, remote → signed AP `Create{Note}` with `mlsKind: welcome` (the answer's `id` is then nil). For a group, the Note also carries the roster so the recipient's IdP can materialise the conversation — see `identity-provider/specs/groups.md § 7` |

#### Delivery Service rules

The server cannot read an MLS message, so its rules are about who may speak for a conversation,
and they hold for what peers deliver as much as for local clients.

- **A conversation exists before its MLS group** — a DM from the friendship's acceptance, a
  group from its creation. A commit or a catch-up for an unknown conversation is `404`. A peer's
  commit for a group unknown here materialises it from the roster it carries, under the rules of
  a group message (`identity-provider/specs/groups.md § 7`); one without a roster is refused
  (`400`).
- **Only active members commit** (`403`). A commit from a peer's actor outside the conversation
  is refused too: it would take an epoch the members need, and the group could not advance.
- **A member's commit goes at the next epoch** — right after the log's latest, 1 for the
  group's first (`Epoch::follows`). One at an epoch already taken loses to the commit there
  (`409 epoch_conflict`); one at any other — past the next, or into a gap — is refused with
  the epoch to propose at (`409 epoch_not_next`, `next_epoch`). Past the next, the log would
  hold a gap no member can catch up through: the proposer holds a state the log never saw. A
  peer's commit is kept at its epoch whatever the latest here: the proposer's instance placed
  it, and deliveries arrive in any order, a later epoch first — the gap it leaves is the one
  the earlier delivery fills, so no member here commits into it.
- **The newest GroupInfo, one a conversation.** A commit comes with the GroupInfo of the epoch it
  opens — the commit's `epoch` —, which is kept only when the commit is stored: one that lost its
  epoch belongs to another history. And only when its epoch is later than the one held, a peer's
  deliveries arriving in any order; the write itself decides (`GroupInfos::keep`), so of two at
  once the later stays. It travels with the commit to the members' instances (§ 7.5), each
  keeping it by the same rule, and is what `GET …/group-info` answers. It shows the instance the
  group's tree — which devices of which accounts —, which it knows already, and holds no key that
  opens a message. A client makes it with each of its commits — an add, a removal, an update, a
  new credential, an external commit —: openmls's GroupInfo of the new epoch, with the ratchet tree
  and the `external_pub` key in it, all a device needs to join the group alone.
- **Only a commit a client makes.** The instance reads each commit's clear header (RFC 9420 § 6:
  `version` `mls10`, `wire_format`, then `group_id` and `epoch`, then a `PublicMessage`'s sender
  type or a `PrivateMessage`'s content type) and takes two kinds only (`CommitBlob::kind`): a
  member's — a `PrivateMessage` whose content is a `commit`, as a group's members send nothing in
  the clear — and an external commit — a `PublicMessage` from a `new_member_commit` sender.
  Anything else is refused `400`, from a client or in a peer's delivery, and nothing is stored nor
  mirrored: a `PublicMessage` from a member, an external sender or a `new_member_proposal` — a
  device asking to join, which a client keeping proposals would fold into its own next commit,
  adding that device unasked; ours keep none (§ 6.3) —, a `PrivateMessage` carrying no commit, a
  Welcome, a GroupInfo, a KeyPackage, another version, bytes the header doesn't read.
- **A device commits itself in only from an approved device.** An external commit (RFC 9420
  § 12.4.3.2) adds a device to the group without any device in it. It is taken only from a
  session that named its device (`403 device_required`), approved under the account's current
  history key (`403 approval_required`) — the rule of § 3.12, "What else takes an approved
  device" (`domain::e2ee::may_commit_externally`): someone with only the password must not join
  the user's conversations. Past that, it is a commit like any other — an active member's, at the
  next epoch. A member's commit takes no device. A peer's delivery isn't asked again: the
  proposer's instance did.
- **A Welcome goes from an active member to an active member** (`403` either way) and never
  changes membership — joining is the group routes' business, with their admin rules. A member's
  own new device is a member already.
- **A Welcome follows who may add the recipient** (`identity-provider/specs/social.md
  § 2`): a 1:1's, or a group's to someone not yet a member, from a sender the recipient doesn't
  admit is refused with `403 Can't add this person`. One's own new device is always welcome.
- **An inbound Welcome** mirrors a group's roster first, when the sender may assert it (see
  `identity-provider/specs/groups.md § 7`). A DM's Welcome can outrun the
  friendship's `Accept`: it opens the pair's DM under its id, as a first message would — or is
  refused when the pair's DM has another id.
- **Redelivery is harmless**: a commit already at its epoch — resent, or a race another member
  won — changes nothing.
- A Welcome is handed out once; claimed ones are deleted a day later, as are KeyPackages claimed
  a day ago.

| Refusal | Status | `error_description` |
|---|---|---|
| Unknown conversation | `404` | `conversation not found` |
| The caller is not an active member | `403` | `not a member of this conversation` |
| The Welcome's recipient is not an active member | `403` | `the recipient is not a member of this conversation` |
| The recipient doesn't admit the sender | `403` | `Can't add this person` |
| Epoch taken | `409` | `epoch_conflict`, with `winning_commit` |
| Epoch free but not the next | `409` | `epoch_not_next`, with `next_epoch` |
| The same, from a peer's inbox delivery | `400` | as above |
| A commit's `commit_blob` or `group_info` not base64, or empty; a peer's commit Note without them (§ 7.5) | `400` | `invalid_request` |
| A `commit_blob` that is neither a member's commit nor an external one | `400` | `` `commit_blob` is not an MLS commit `` |
| The same, in a peer's commit Note | `400` | ``MLS commit Note `content` is not an MLS commit`` |
| An external commit from a session that named no device | `403` | `device_required` |
| An external commit from a device not approved under the current history key | `403` | `approval_required` |
| No GroupInfo held (`GET …/group-info`) | `404` | `no GroupInfo is held for this conversation` |

### History backup

| Endpoint | Description |
|---|---|
| `GET /api/history/key` | The account's history key (§ 3.6–3.7): `{ generation, salt, check_value, approval_public_key, set_by_device }`, bytes in standard base64; `set_by_device` is the device whose session set the generation (`null` only once that device's row is gone). `404` before its first device sets one |
| `PUT /api/history/key` | `{ generation, salt, check_value, approval_public_key }` — 16, 32 and 32 bytes, standard base64 (`400` otherwise). From a session that has named its device (`403 device_required` otherwise), which the key records as `set_by_device`. Set only for the generation right after the current one, 1 when there is none: a compare-and-set, so two devices setting the same generation make one, and the other is answered `409 history_key_conflict` with `current_generation` (`0` for none). The very key held already — the same generation, salt, check value and approval key — is a retry: `204`, nothing written. Generation 1 takes no recent password; any later one does, as it erases the archive (`identity-provider/specs/auth.md § 1`, "Sensitive actions"), and is set at once from a device approved under the current generation, otherwise only through that device's own matured start over request (`403 start_over_required`, `403 start_over_not_ready` with `ready_at`) — the checks in the order of § 3.12. In one transaction: the key replaced, the account's archive erased, the passphrase approvals of older generations dropped (§ 3.9), the account's key shares deleted (§ 3.11), its open start over requests ended — the setter's used, any other superseded (§ 3.12). `204` |
| `POST /api/history/start-over` | No body. From a session that named its device (`403 device_required`), unrevoked (`403`), with a DRK (`409 no_root_key`), on an account with a history key (`409 no_history_key`), the device not approved under it (`409 already_approved`): it asks to set the next generation (§ 3.12). `201 { id, created_at, ready_at }`; the same device asking while its request is open gets it back, `200`; another device's open request is `409 start_over_pending`; 3 an account a day (`429 too_many_requests`). Pushes `start_over_requested { request_id, device_id, display_name, ready_at }` to the approved devices' sessions, and a push notice to their phones (`identity-provider/specs/push.md § 2`) |
| `GET /api/history/start-over` | The account's open request, for its device and for the approved devices (`403 approval_required` for any other, its own ended request or not); with none open, the device's own latest one, until it is deleted: `{ id, device_id, display_name, created_at, ready_at, ended }` — `device_id` the device asking, `ready_at` as of now, `ended` `{ reason, at }` or `null` while open. `404` when there is none of either (§ 3.12) |
| `DELETE /api/history/start-over/:id` | No recent password. A device approved under the generation it would replace cancels it; the device asking withdraws it; any other `403 approval_required` — decided again under the request's lock. `204`, and `start_over_cancelled { request_id, reason }` to the sessions of the device asking and of the approved devices. One ended `410 start_over_ended`; another account's or unknown `404`. Ended requests are deleted a week after they ended |
| `POST /api/history/messages` | `{ generation, entries }`: a batch of 1 to 50 entries (`400` otherwise; a nonce is 12 bytes), sealed under `generation` — the current one only (`409 stale_history_key`, also while none is set; § 3.8). Then from a session whose device is approved under it (`403 approval_required`, nothing stored; § 3.12, "What else takes an approved device"). Every `conversation_id` must be one the caller is or was a member of — leaving a group keeps the history already read — or the batch is refused whole (`403`). Idempotent upsert on `(user_id, id)` — the first entry stored under a message id stays; the user's other devices' uploads of it no-op. No recent password. Answers `{ inserted }`, how many were new |
| `GET /api/history/messages?after_id=&after_created_at=&limit=` | Keyset pagination over `(created_at DESC, id DESC)`, limit clamped 1..=500, default 100. `next_cursor` names the page's last entry, and is `null` only on an empty page; `after_id` and `after_created_at` (RFC 3339) go together (`400`) |
| `DELETE /api/history/messages` | Erase the user's archive: Settings → Devices → Clear history backup. The history key and its generation stay: every device goes on saving under it. Takes a password typed in the last 10 minutes (`identity-provider/specs/auth.md § 1`, "Sensitive actions") and, once the account has a history key, a session whose device is approved under it (`403 approval_required`; § 3.12, "What else takes an approved device"). Erases only under the generation it was decided on: one set since is `409 stale_history_key`, and what was saved under it stays (§ 3.8). An account with no history key erases nothing. Answers `{ deleted }`, how many entries went |
| `POST /api/history/key-shares` | `{ recipient_device_id, generation, enc, ciphertext, signature }` — `enc` 32 bytes, `ciphertext` 1 to 1024, `signature` 64, standard base64 (`400` otherwise): the session's device shares the passphrase of `generation` with `recipient_device_id`, sealed for its HPKE key and signed by the sender's DRK over the `PINAI-HISTORY-SHARE-v1` bytes of § 7.2 (§ 3.11). From a session that named its device, the sender; under the current generation, which the sender holds and is approved under; to another unrevoked device of the account with an HPKE key, approved under it, approved by the sender itself (`by: "device"`, over the root key it holds), and not holding it. `204`; a share held already for the recipient and generation — this one or another approver's — is kept and answered `204` too. Only a new share pushes `history_key_ready { device_id }` to the recipient device's sessions |
| `GET /api/history/key-shares` | The share waiting for the session's device under the current generation: `{ sender_device_id, generation, enc, ciphertext, signature, created_at }`, bytes in standard base64. `404` when none waits — none was made, it said it holds the generation, or the account has no history key |

| Refusal | Status | `error` |
|---|---|---|
| No history key yet (`GET /api/history/key`) | `404` | `not_found` |
| Setting the key, saying a device holds it, sharing it or reading a share, from a session that named no device | `403` | `device_required` |
| Saying another device than the session's holds the key | `403` | `device_mismatch` |
| A generation that isn't the one right after the current one | `409` | `history_key_conflict`, with `current_generation` |
| A generation past the first, the password not typed in the last 10 minutes | `401` | `insufficient_user_authentication` |
| A generation past the first from a device not approved, with no open request of its own | `403` | `start_over_required` |
| The same, its request not matured yet | `403` | `start_over_not_ready`, with `ready_at` |
| Reading another device's request, or ending it, from a device not approved; revoking an approved device, or saving to the backup or clearing it, from a device not approved or a session naming none | `403` | `approval_required` |
| Asking to start over on an account with no history key | `409` | `no_history_key` |
| Asking to start over from an approved device | `409` | `already_approved` |
| Asking while another device's request is open | `409` | `start_over_pending` |
| A fourth request within the day | `429` | `too_many_requests` |
| Ending a request that ended | `410` | `start_over_ended` |
| No open request (`GET /api/history/start-over`), or ending one not the account's | `404` | `not_found` |
| An upload, a device's report or a share naming a generation that isn't the current one, or while none is set; a clear decided under a generation replaced since | `409` | `stale_history_key` |
| A share malformed: `enc`, `ciphertext` or `signature` not base64 or not their size | `400` | `invalid_request` |
| A share to the sending device itself | `400` | `invalid_request`, "A device shares the history key with another device" |
| A share whose signature doesn't verify under the sender's DRK | `400` | `invalid_request`, "signature does not verify over the share" |
| Sharing from a revoked device, or to one | `403` | `access_denied` |
| A share to a device not the account's, or unknown | `404` | `not_found` |
| No share waiting for the session's device (`GET /api/history/key-shares`) | `404` | `not_found` |
| Sharing from, or to, a device with no DRK | `409` | `no_root_key` |
| A share to a device with no HPKE key | `409` | `no_hpke_key` |
| Sharing from a device that hasn't said it holds the generation | `409` | `history_key_not_held` |
| Sharing from, or to, a device not approved under the current generation | `409` | `not_approved` |
| A share to a device the sender didn't approve itself | `409` | `not_the_approver`, "Only a device that approved this one shares the history key with it" |
| A share to a device that holds the generation already | `409` | `history_key_held` |

### WebSocket events (server → client)

| Event | When |
|---|---|
| `new_dm` | A peer sent a message in a conversation the recipient is in |
| `message_edited` | Sender replaced the ciphertext for one of their existing messages |
| `mls_welcome_ready` | A Welcome bundle was just deposited for one of the recipient's devices |
| `group_created` | The recipient's IdP materialised a federated group from an inbound Note's roster snapshot |
| `device_joined` | A new device of *this user* completed first-time DRK registration. Other live sessions of the same user read the device list again: the device is announced until one of them approves it, and added to their conversations once approved (§ 3.9, § 6.2) |
| `key_packages_low` | A claim left one of *this user's* devices at the refill threshold, or found none left. Each live session tops its own device up (§ 3.5) |
| `device_approved` | `{ device_id }`: a device of *this user* was approved (§ 3.9). Every live session reads `GET /api/keys/devices` again |
| `approval_requested` | `{ request_id, device_id, display_name }`: another device of *this user* asks to be approved (§ 3.10). To the sessions of the account's devices but the asking one |
| `approval_message` | `{ request_id, seq }`: the other side of a request posted; the device reads `…/messages?after=`. To the other side's sessions — while nobody answers, every device's but the asking one's |
| `approval_closed` | `{ request_id }`: a request ended — closed by a side, replaced by its device's next one, or a side revoked —, to both sides' sessions (every device's while nobody answers); or another device answered it, to the devices left out. Sessions that named no device hear none of the `approval_*` pushes |
| `history_key_ready` | `{ device_id }`: a key share waits for the device (§ 3.11), which reads `GET /api/history/key-shares`. To that device's sessions only; a device that missed it reads its share when it next lacks the passphrase |
| `start_over_requested` | `{ request_id, device_id, display_name, ready_at }`: a device of *this user* not approved asks to start the history over (§ 3.12). To the approved devices' sessions; one that missed it reads `GET /api/history/start-over` |
| `start_over_cancelled` | `{ request_id, reason }`: a start over request ended unused — `cancelled`, `withdrawn`, its device `approved` or `revoked`, or `superseded` by an approved device's replacement. To the sessions of the device asking and of the approved devices |
| `dm_delivery_failed`, `friend_request`, `friend_accepted`, `friend_removed`, `presence_update`, `typing`, `heartbeat_ack` | (Out of scope for this spec — see other specs) |

---

## 6. Scenarios

### 6.1 First-ever sign-in (brand-new user, brand-new device)

```mermaid
sequenceDiagram
    participant U as User
    participant Web as Web client
    participant IDB as IndexedDB
    participant IdP

    U->>Web: complete OIDC sign-in
    Web->>IDB: getOrCreateDeviceId()
    Web->>Web: ed25519 keygen → DRK; X25519 keygen → HPKE key, signed by the DRK
    Web->>IDB: store DRK and HPKE private halves (sealed)
    Web->>IdP: POST /api/keys/devices {device_id, drk_public_key, hpke_public_key, hpke_key_signature}
    IdP->>IdP: sign canonical(actor, device, drk_pub, expires_at, kid)
    IdP-->>Web: {signature, kid, issued_at, expires_at, signed_message}
    Web->>IDB: store attestation
    Web->>IdP: PUT /api/sessions/current/device {device_id, signature: its root key's, over this session}
    IdP-->>Web: 204 (the session names its device)
    Web->>Web: leaf signing keypair → credential JSON (DRK pub + IdP attestation + the DRK's leaf binding)
    Web->>Web: generate initial KeyPackage batch (50), each over that key and credential
    Web->>IdP: POST /api/keys/packages {batch}
    IdP->>IdP: persist KeyPackages
    Web->>Web: BIP-39 mnemonic → 24 words
    Web->>Web: random 16-byte salt → HAK → check value, approval public key
    Web->>IDB: the words and their key as pending (sealed): never shown, never used
    Web->>IdP: PUT /api/history/key {generation: 1, salt, check_value, approval_public_key}
    IdP-->>Web: 204
    Web->>IDB: the pending words kept as the device's passphrase
    Web->>Web: sign PINAI-DEVICE-APPROVAL-v1 for itself with the approval key
    Web->>IdP: POST /api/keys/devices/:device_id/approvals {by: passphrase, generation: 1, signature}
    IdP-->>Web: 204
    Web->>IdP: PUT /api/keys/devices/:device_id/history-key {generation: 1}
    Web->>U: show 24 words on RecoverySetupPage
    U->>Web: Continue / Skip → /home
```

The session names its device right after registering it: setting
generation 1, approving the device with its approval key and saying the
device holds it all take a session that has named its device (§ 3.6,
§ 3.9). The words are kept and shown only once the account's key is
theirs: should another device of the account set generation 1 first
(`409 history_key_conflict`), they are dropped unseen, and this device is a
second device on an account with a key (§ 6.2). Until then they wait as
pending, sealed on the device, so an answer lost to a reload loses no
words: the device's next start settles them — kept when the key in force
is theirs, sent again when the account has none, dropped when another is
in force. Only a first device's generation 1 is ever sent again by
itself: a later generation's pending words — a start over's — are kept
when they are in force and dropped otherwise, never sent without the
user's own "Erase and start over". The first device approves itself, so it is the account's first
approved device. The user is now able to send and receive E2EE messages.
The history key's generation 1 and the locally-stored passphrase mean
every future decrypted message will be archived to `/api/history/messages`
under HAK.

### 6.2 Same user signs in on a second device

```mermaid
sequenceDiagram
    participant U as User
    participant Mobile as New device
    participant Laptop as Existing device
    participant IdP

    U->>Mobile: OIDC sign-in
    Mobile->>Mobile: gen DRK and HPKE key, store locally (sealed)
    Mobile->>IdP: POST /api/keys/devices {device_id, drk_public_key, hpke_public_key, hpke_key_signature}
    IdP-->>Mobile: attestation
    Mobile->>IdP: PUT /api/sessions/current/device {device_id, signature: its root key's, over this session}
    IdP-->>Mobile: 204 (the session names its device)
    Mobile->>IdP: GET /api/history/key
    IdP-->>Mobile: the history key (the account has one)
    IdP-->>Laptop: WS device_joined {actor, new_device_id, drk_pub}
    Note over Laptop: the mobile is announced: not approved yet
    Note over Mobile: is approved with a code (§ 6.10),<br/>or with the account's 24 words (§ 6.4)
    Mobile->>IdP: POST /api/keys/packages (initial batch), once approved
    IdP-->>Laptop: WS device_approved {device_id: mobile}
    Laptop->>IdP: GET /api/keys/devices
    Laptop->>Laptop: the mobile's chain verifies, and it is approved (§ 3.9)
    loop for each conversation laptop is in
        Laptop->>IdP: POST /api/keys/packages/claim {actor_uri: self, device_id: new_device_id}
        IdP-->>Laptop: KeyPackage (mobile's)
        Laptop->>Laptop: attestation, leaf binding and approval check out (§ 3.4); build MLS Add commit + Welcome
        Laptop->>IdP: POST /api/mls/groups/:id/commits
        Laptop->>IdP: POST /api/mls/welcomes
        IdP-->>Mobile: WS mls_welcome_ready
        Mobile->>IdP: GET /api/mls/welcomes?device_id=<self>
        Mobile->>Mobile: join group
    end
```

The mobile can now decrypt *future* messages in every conversation; past
ones come back from the archive once it holds the passphrase (§ 6.4,
§ 6.10). Until it is approved it stays on the new-device page and
publishes no KeyPackage: nobody adds it to a conversation, and it is
announced on each of the account's devices until one approves it, the
words are typed on it, or it is signed out.

**Offline case** — if every other device of the user is offline at the
moment of registration, the WS push lands nowhere. The reconcile-on-WS-
connect path inside `useDeviceFanout` handles this: every time any
device of the user comes online, it pulls `/api/keys/devices` and runs
the same fanout for any approved device it doesn't yet have an MLS leaf
for in every conversation.

**The fanout's rules** (`IE2eePort.addOwnDevices`, `devicesToAdd` in
`@pinai/domain/models/group`):

- Only a device holding the current passphrase, its derived approval key the
  stored one, adds siblings — those it finds approved (§ 3.9) over the root
  key whose chain JWKS → attestation → DRK verifies (§ 3.3), from a
  KeyPackage whose leaf binding verifies under that DRK (§ 3.4) — and it
  reads the device list again before it adds or removes one. One nobody
  approved is announced, never added.
- Such a device that meets, in a conversation it holds, a leaf of its own
  account whose credential's root key the device list doesn't show
  approved for that device — brought in by a contact's add (§ 6.5) —
  announces it and commits it out, if the instance carries the commit
  (§ 3.9).
- A device adds its siblings only to groups it holds keys for. One that holds
  none founds nothing: a group founded there would hold only it, and its commit
  would take an epoch from the real one.
- Each device is added with a KeyPackage of its own — claimed by its device id,
  never "any device of this account" — one device a commit, the leaves looked
  at again after each.
- A commit that loses its epoch (`409`) to another is dropped, the group catches
  up on the DS's log, and the leaves are looked at again: another of the user's
  devices may have added this one meanwhile. At most five times, and never again
  when catching up didn't move the group: each try takes a KeyPackage.
- **A commit's answer lost.** A device can't apply its own commit from the log:
  one the DS took while its answer never came would leave the group where it is
  for good. So the device keeps a commit as pending, with its digest and the
  Welcome it goes with, before it posts it. After a `409` or no answer, it reads
  the log at that epoch: its own commit there, it merges it and sends the
  Welcome; another's, the epoch was lost. With no answer and nothing there, or a
  log it can't read, the commit stays pending, over a restart too: the next
  catch-up that finds it merges it, and the next change to the group drops it if
  it never arrived. A refusal drops it at once. This holds for every commit of a
  member (§ 3.4, § 6.6, § 6.8); an external commit has its own rule (§ 6.14).
- A device makes one change to a conversation's MLS state at a time — a commit
  of its own, a catch-up, a join from a Welcome, a group dropped — so it never
  applies a commit, its own pushed back by the DS included, over one it is still
  making. A run goes over every conversation the device
  holds keys for: it first applies the commits the DS holds past its epoch, then
  adds the siblings missing. It runs when the device list refreshes (the
  `device_joined` and `device_approved` pushes only refresh it), when the
  conversation list changes,
  and when the device comes to hold a group — founded on a first send, joined
  from a Welcome or by itself (§ 6.14; `IE2eePort.onGroupHeld`) —, in the
  conversation list yet or not.
- A device applies a group's commits as the `mls_commit` push announces them
  (`IE2eePort.catchUp`), so its next message is sent at the epoch the others
  are at: one sent from an epoch they left is read by none of them.
- A contact's first add takes a KeyPackage of each of their devices (§ 6.5), so
  all of them read the conversation from the start; only one with no KeyPackage
  left then waits for a sibling to add it.
- Each device shows what the user's other devices send: a message from the
  user's own account is this device's echo only when it holds a copy of it
  (`isHeldHere` in `@pinai/domain/models/own-messages`). Any other is decrypted
  like anyone's; one that doesn't decrypt — MLS never decrypts a device's own —
  shows nothing, never a placeholder, until the archive brings it (§ 6.3).

Every member's Welcome carries the ratchet tree (the extension), not only the
founder's: the device adding a sibling, or an admin adding someone later, is
seldom the founder, and a joiner builds the group from the Welcome alone.

### 6.3 Receiving a message

```mermaid
sequenceDiagram
    participant Sender
    participant IdP
    participant Receiver
    participant Buffer as Local archive buffer
    participant Key as History key

    Sender->>IdP: POST /api/dm {mls_ciphertext}
    IdP->>IdP: persist row, fan out
    IdP-->>Receiver: WS new_dm
    Receiver->>Receiver: MLS decrypt → ApplicationMessage
    Receiver->>Receiver: push to dm slice (UI)
    Receiver->>Buffer: bufferDecryptedForArchive(convo_id, msg_id, JSON(app))
    Note over Buffer: 2-second flush timer<br/>or 10-entry burst
    Buffer->>Receiver: derive HAK if not cached
    alt HAK not yet derived
        Receiver->>Receiver: load passphrase from IDB
        Receiver->>Key: GET /api/history/key
        Receiver->>Receiver: Argon2id(passphrase, salt) → HAK (cached)
    end
    loop per buffered entry
        Receiver->>Receiver: AES-GCM encrypt(plaintext, HAK, fresh nonce, aad PINAI-ARCHIVE-v1 of its ids)
    end
    Receiver->>IdP: POST /api/history/messages {generation, batch}
```

The server only sees the MLS ciphertext (per-message) and later the
HAK-encrypted plaintext copy in the archive. Neither lets it read the
message content without breaking the underlying cryptography.

**A message overtaken by a commit.** A message and a commit travel
separately, and one sent just before a commit can arrive after it —
from another instance especially, and often, since each device added to
a conversation is a commit. Each device therefore keeps, for its last
five epochs, the keys of the messages it hasn't read yet (openmls
`max_past_epochs`, set where a group is created and where one is joined):
such a message decrypts once the commit is applied. Each key is still
deleted once used, so what has been read stays out of reach.

**A proposal is dropped.** No client of ours sends one: every change to a
group is a commit of the device making it. A proposal received — a
member's, or a join proposal from a device outside the group — is read
and dropped, never kept: openmls folds the proposals a group keeps into
its next commit, so one kept would let anyone able to put a message in
the conversation — someone with only a user's password — have a member's
device commit it, a join proposal adding their device unasked. And a
device's commit carries only its own proposals, whatever its group holds.
A commit referring to a proposal sent apart, which none of ours makes,
doesn't apply.

**A message from before the device was in.** MLS gives a device no key to what
was written before it joined, and none will come. Another of the user's devices
that read the message put it in the archive (§ 3.8), so each time a conversation
opens, once its history is read, the device looks there for what it couldn't
read: the messages it shows as `[encrypted]`, and the history rows it shows
nothing for. It pages the archive newest first (`GET /api/history/messages`)
down to the date of the oldest one wanted, less five minutes — a message's date
can be another instance's clock —, 2,000 entries at most, and opens that
conversation's entries as a restore does (§ 6.4). Only the messages wanted go
in, with their edits and reactions: one the device already reads is never
replaced. One the archive hasn't is looked for again at a later opening, after
30 s, then twice as long each time, an hour at most. A device that doesn't hold
the words looks for nothing.

### 6.4 Restoring history on a new device

The user reaches `/onboarding/recovery-restore` either by direct URL or
via Settings → Devices → "Restore history." Typing the 24 words is one
flow whatever brings the user there: the words checked, the device
approved by them, its generation reported, the archive restored. Words
received in a key share (§ 3.11, § 6.10) go through the same flow from the
check on.

```mermaid
sequenceDiagram
    participant U as User
    participant Web as New device
    participant IDB as IndexedDB
    participant IdP
    participant Store as dm slice

    U->>Web: type 24 words
    Web->>IdP: GET /api/history/key
    IdP-->>Web: {generation, salt, check_value, approval_public_key, set_by_device}
    Web->>Web: Argon2id(words, salt) → candidate HAK → its check value and approval key
    alt the check value differs
        Web->>U: "Wrong passphrase"
    else the stored approval public key differs from the one derived
        Web->>U: a warning: the key was changed; nothing new is trusted
    else both match
        Web->>IDB: save the words and their generation (sealed)
        Web->>Web: sign PINAI-DEVICE-APPROVAL-v1 for itself with the approval key
        Web->>IdP: POST /api/keys/devices/:device_id/approvals {by: passphrase, generation, signature}
        IdP-->>Web: 204, then WS device_approved to the account's sessions
        Web->>IdP: PUT /api/keys/devices/:device_id/history-key {generation}
        IdP-->>Web: 204
        loop until next_cursor is null
            Web->>IdP: GET /api/history/messages?after_id=&after_created_at=
            IdP-->>Web: {entries, next_cursor}
            loop per entry
                Web->>Web: AES-GCM decrypt(ciphertext, HAK, nonce, aad PINAI-ARCHIVE-v1 of its ids)
                alt auth tag valid
                    Web->>Store: pushDmMessage(conversation_id, parsed Message)
                    Note over Web: restored++
                else auth tag fails
                    Note over Web: a damaged entry, skipped++
                end
            end
        end
        Web->>U: toast "Restored N messages" / "No archive"
    end
```

The words are checked before anything is read: the HAK derived from them and the generation's
salt must give the generation's check value, and the approval key derived from it the stored
approval public key (§ 3.7). A wrong check value is "Wrong passphrase", whether the archive holds
entries or not, and nothing is kept. A right check value with another approval public key means the
instance changed the key: the device trusts no approval made by it and warns (§ 3.9).

When both match, the device keeps the words with their generation and approves itself: the request
comes from the session that named it, and names the generation it derived the key under — a new
generation set meanwhile refuses it (`409 stale_history_key`), and the device reads the key again.
The other devices see it approved on `device_approved`, or on their next look at the device list.
It then says it holds the generation and pages the archive under the HAK, each entry opened with
the ids it comes back under as associated data (§ 7.3) and filed under them only. Every entry is
the current generation's (§ 3.8), so one failing its auth tag — damaged, or moved to other ids —
is skipped, never a sign of a wrong passphrase, and an empty archive restores nothing: "No
archive". An account with no
history key (`404`) has nothing to restore. Setting a new generation drops the approvals made with
the old words, so after a start over a device approves itself again with the new ones.

### 6.5 Sending a message to a new contact

```mermaid
sequenceDiagram
    participant Alice
    participant AliceIdP as Alice's IdP
    participant BobIdP as Bob's IdP
    participant Bob

    Alice->>AliceIdP: ensureGroupExists(convo, bob@idp.bob.com)
    AliceIdP->>BobIdP: HTTP-Sig POST /api/keys/packages/claim/devices {actor: bob}
    BobIdP-->>AliceIdP: a KeyPackage of each of bob's devices
    AliceIdP-->>Alice: KeyPackages
    Alice->>Alice: verify each attestation (fetch BobIdP JWKS) and leaf binding
    loop each of bob's devices
        Alice->>Alice: build MLS Add commit + Welcome
        Alice->>AliceIdP: POST /api/mls/groups/:id/commits
        Alice->>AliceIdP: POST /api/mls/welcomes {recipient: bob, device}
    end
    loop each other device of Alice's, approved
        Alice->>AliceIdP: its KeyPackage claimed, its Add commit, its Welcome (§ 6.2)
    end
    AliceIdP->>BobIdP: signed AP Create{Note} mlsKind=welcome
    BobIdP-->>Bob: WS mls_welcome_ready
    Bob->>BobIdP: GET /api/mls/welcomes
    Bob->>Bob: join group; check every leaf — bob's own devices approved and listed
    Alice->>Alice: encryptOutbound → mls_ciphertext
    Alice->>AliceIdP: POST /api/dm {mls_ciphertext}
    AliceIdP-->>BobIdP: AP delivery
    BobIdP-->>Bob: WS new_dm
```

The verification step on Alice's side — "fetch BobIdP JWKS", then the leaf
binding under the attested DRK (§ 3.4) — is the moment Alice's client
decides whether to trust this leaf as belonging to Bob. JWKS is cached for
an hour; rotation safety comes from `invalidate(issuer)` and retry on
verify-failure. Alice can't see Bob's approvals: she adds every device
Bob's instance attests for him (§ 2). Bob's devices can: each one in the
conversation holding Bob's current passphrase checks the leaves of Bob's
own account by their root keys, and one whose root key Bob's device list
doesn't show approved for that device is announced on Bob's devices and
committed out — if Bob's instance carries the commit (§ 3.9). The same
holds for a group that adds Bob. A conversation Bob's instance opens in
Bob's name with a device of its own, where none of Bob's devices is ever
added, escapes this check (§ 2).

**The founder's own devices come in before the first message.** A device reads
nothing written before it was in, so the founding device adds the account's
other devices, by the fanout's rules (§ 6.2), before it encrypts anything: they
read the conversation from its first message. One that can't be added — no
KeyPackage left, a commit that fails — holds nothing up: the message goes, and
the fanout adds that device after. A founder that isn't acting yet — without the
words, or before it reviewed the device list — adds none and sends all the same.
What the devices added later missed, the archive brings back (§ 6.3).

A device founds a conversation's group only when it holds none and the
conversation has none — no GroupInfo held (§ 5) —, and two sends at once
found it once. If the first add fails — most often because another device
founded the group first, and the commit at epoch 1 is taken (`409`) — the
device drops the group it founded rather than keep one that holds only
itself, where what it sends would be read by nobody. A conversation that
has a group is never founded again: the message waits ("sending") until the
device is in — added by one of its siblings (§ 6.2), by the other side's
founding add, or joined by itself (§ 6.14).

### 6.6 Revoking a compromised device

```mermaid
sequenceDiagram
    participant U as User
    participant Web as Other device (approved)
    participant IdP

    U->>Web: Settings → Devices → Revoke
    Web->>IdP: POST /api/keys/devices/:device_id/revoke
    IdP->>IdP: mark user_devices.revoked_at = now(), drop the approvals it signed and its key shares, close its approval requests, then end the device's sessions (a web app's with its browser session)
    Note over IdP: its tokens and sockets stop at once;<br/>future /api/keys/packages/claim<br/>requests for this device fail
    loop for each leaf naming the revoked device, in each conversation it is in
        Web->>Web: build MLS Remove commit
        Web->>IdP: POST /api/mls/groups/:id/commits
    end
```

The flag, the HPKE key cleared, the approvals the device signed dropped, the key shares it sent or
was sent and its push registration deleted, its approval requests closed and its start over request
cancelled are one write:
a device approved through it alone needs another approval (it normally holds the passphrase by
then and approves itself), a share it signed is never read, the other side of a request it took
part in gets `approval_closed`, and the approved devices get `start_over_cancelled` for its start
over (§ 3.12).

The IdP goes first. It may refuse — a password typed more than 10 minutes ago
(`identity-provider/specs/auth.md § 1`, "Sensitive actions"), or an approved
device revoked from a device nobody approved (`403 approval_required`,
§ 3.12) — and then nothing was done: the user types it again and revokes
once more, or revokes from an approved device. Once it answered, the
device is signed out and can read nothing new while the commits go out.

Every leaf whose credential names the device goes, not only the first
found: a copy of its credential over another key — a forgery a member
slipped in — would otherwise stay in its place.

MLS Remove commits provide post-compromise security: future epochs use
a key schedule the revoked leaf was never part of. The directory-level
flag stops the server from handing out fresh KeyPackages from the dead
device, and the device is signed out: each session names the device it
signed in, and a web app's ends with the browser session it signed in
through, so the cookie left on that device signs nothing in again without
the password (`identity-provider/specs/auth.md § 1`, "Sessions and devices").
Every other device of the user's remembers the revocation (§ 3.9).

A revoked device that held the 24 words keeps them: with them and a session
it could still open the archive and approve a device by the passphrase.
Cutting it off takes replacing the words (§ 6.12) from one of the user's
devices that holds them: that device sets the next generation, re-saves
the history it holds under the new words, and the old words approve and
open nothing any more. With no such device left, a start over (§ 6.11)
does the same, and the archive is lost.

### 6.7 Silent attestation renewal

```mermaid
sequenceDiagram
    participant Web
    participant IdP

    Note over Web: on next session-start /<br/>or KP refresh tick
    Web->>Web: loadDeviceAttestation()
    Web->>Web: expires_at - now() < 30 days?
    alt within renewal window
        Web->>IdP: POST /api/keys/devices {device_id, drk_public_key, hpke_public_key, hpke_key_signature} (same DRK)
        IdP-->>Web: fresh attestation (new expires_at)
        Web->>Web: saveDeviceAttestation
        Web->>IdP: in each group held: a commit updating its own leaf's credential (§ 3.4)
    else not yet due
        Web->>Web: short-circuit
    end
```

Renewal reuses the existing DRK — only the attestation's `expires_at`
moves forward, and the HPKE key registered stays (§ 3.3). KeyPackages
already in the server's stash stay valid.
New KeyPackages built after renewal carry the fresh attestation, and the
device's leaf in each group it holds is updated to it (§ 3.4, "Keeping
leaves current"). The check runs when the device enters the app and at
each 6-hour KeyPackage tick, so a device left open for weeks renews too.

### 6.8 Someone leaves a group's MLS state with its roster

Taking someone off a group's roster (`identity-provider/specs/groups.md § 3`) takes
nothing from them cryptographically: their devices still hold the group's keys. So every device of
someone the roster no longer holds is committed out of the MLS group — one Remove commit a leaf,
each posted to the DS, after the roster change, never before (the IdP validates the change first:
an admin, never the last one):

- **A removal**: the remover's client, right after `DELETE /api/groups/:id/members/:actor_uri`
  succeeds, with the roster `GET …/members` then answers.
- **A leave**, which can't commit the leaver's own devices out, **or a removal that stopped short**:
  an admin's client, on `member_removed` and whenever it opens the group, compares the MLS group's
  leaves (by their credential, § 7.1) with the roster and commits out every device of an actor it
  doesn't hold, every leaf whose credential doesn't decode — it can be no member's —, and every leaf
  whose credential fails its checks though it names a member (§ 3.4). Nothing happens when the roster doesn't hold the admin themselves.

Commits race: two admins catching up at once both build a Remove at the same epoch. The second
gets `409`; its client drops its pending commit, catches up on the DS's log — which may already
have removed what was left — and looks again. A commit that never reaches the DS is dropped once the
log shows it isn't there (§ 6.2, "A commit's answer lost"), so the device can still commit, and the
next look at the group finishes the work.

```mermaid
sequenceDiagram
    participant A as Alice (admin)
    participant IdP
    participant B as Bob's devices
    A->>IdP: DELETE /api/groups/:id/members/carol
    A->>IdP: GET /api/groups/:id/members
    loop each leaf of an actor the roster doesn't hold
        A->>A: MLS Remove commit
        A->>IdP: POST /api/mls/groups/:id/commits (epoch n+1)
        alt 409 — another member took epoch n+1
            A->>A: drop the pending commit, catch up, look again
        end
    end
    IdP-->>B: mls_commit — Bob's devices move on without Carol's
```

A device committed out keeps the group as it stood, so the messages up to the removal still decrypt
there. Added back, it is sent a Welcome to a group it already holds: the Welcome replaces that group
only when it brings a later epoch. A Welcome no later than the group held leaves it as it is, as when
both sides founded the group at once. A removed member who clears the group from their list
(`DELETE /api/groups/:id`) drops its MLS state from the device, with its cached history; being added
again then joins it afresh.

### 6.9 Keeping the KeyPackage stash topped up

```mermaid
sequenceDiagram
    participant Claimer as Claimer (via its IdP)
    participant IdP as Alice's IdP
    participant Web as Alice's device

    Claimer->>IdP: POST /api/keys/packages/claim {actor: alice}
    IdP->>IdP: take the oldest package — 20 left on the device
    IdP-->>Claimer: KeyPackage
    IdP-->>Web: WS key_packages_low
    Web->>IdP: GET /api/keys/packages/status
    IdP-->>Web: {devices: [{device_id, available: 20, needs_refill: true}], cap: 100}
    Web->>Web: generate 80 KeyPackages
    Web->>IdP: POST /api/keys/packages {batch}
```

The device runs the same top-up when it enters the app and every 6
hours while it stays open, so a push it missed while offline is made
up on its next start. A claim that finds nothing answers `409` and
still pushes: once the owner's device has refilled, adding them again
succeeds. The status lists only devices with a package left, so a
device it doesn't list is refilled the same way, to the cap.

### 6.10 Approving a new device with a code

The phone has just signed in, registered its DRK and HPKE key and named its device; the laptop is
an approved device of the same account, holding the current generation's passphrase. The code
approves the phone; the laptop then shares the passphrase with it, and the phone restores the
archive by itself.

```mermaid
sequenceDiagram
    participant P as Phone (new)
    participant I as IdP
    participant L as Laptop (approved)
    P->>I: POST /api/keys/devices/approval-requests
    I-->>P: 201 {id, expires_at}
    I-->>L: WS approval_requested {request_id, device_id, display_name: "Chrome on Android"}
    Note over P: shows a 6-digit code
    Note over L: "New sign-in on Chrome on Android — type the code it shows"
    P->>I: POST …/approval-requests/:id/messages {SPAKE2 message}
    I-->>L: WS approval_message {request_id, seq: 1}
    L->>I: GET …/messages?after=0
    L->>I: POST …/messages {SPAKE2 message} — binds the request to the laptop
    I-->>P: WS approval_message {request_id, seq: 2}
    Note over I: the account's other devices get approval_closed: their prompt goes
    P->>I: GET …/messages?after=1
    Note over P,L: each confirms the other knew the code, then sends its DRK and HPKE key sealed under the exchange's keys (§ 3.10), relayed the same way
    L->>L: the phone's keys are the listed ones: kept as its handshake partner
    L->>I: POST /api/keys/devices/:phone/approvals {by: device, signature}
    I-->>P: WS device_approved {device_id: phone}
    I-->>L: WS device_approved {device_id: phone}
    P->>I: GET /api/keys/devices — the laptop's approval of it verifies under the exchanged key
    P->>I: POST /api/keys/devices/:laptop/approvals {by: device, signature}
    L->>I: DELETE /api/keys/devices/approval-requests/:id
    I-->>P: WS approval_closed {request_id}
    Note over L: the phone is approved: added to the laptop's conversations (§ 6.2), and sent the passphrase
    L->>L: HPKE-seal the 24 words for the phone's HPKE key (aad PINAI-HISTORY-SHARE-v1), sign with its DRK
    L->>I: POST /api/history/key-shares {recipient_device_id: phone, generation, enc, ciphertext, signature}
    I->>I: both approved under the generation, the phone by the laptop; the laptop holds it, the phone not; the signature verifies
    I-->>L: 204
    I-->>P: WS history_key_ready {device_id: phone}
    P->>I: GET /api/history/key-shares
    I-->>P: {sender_device_id: laptop, generation, enc, ciphertext, signature, created_at}
    P->>P: from the laptop it approved; signed by the DRK the exchange gave; opens; the words give the check value and approval public key
    P->>I: POST /api/keys/devices/:phone/approvals {by: passphrase, generation, signature}
    P->>I: PUT /api/keys/devices/:phone/history-key {generation}
    I->>I: the phone's share deleted
    P->>I: GET /api/history/messages … (the restore of § 6.4)
    Note over P: "Your history is back"
```

Each side signs the other's DRK as it came out of the exchange: should the instance list another
key for that device, the approval doesn't verify over it, and is refused. A wrong code fails the
exchange; the device that finds it wrong closes the request, and a new attempt is a new request,
with a new code. A device that comes online meanwhile lists the open requests
(`GET /api/keys/devices/approval-requests`); once the laptop answered, any other device of the
account is refused (`409 approval_request_taken`). The phone trusts the laptop from the exchange
alone until it holds the passphrase (§ 3.9); once it does, it approves itself with the approval
key and checks every chain from the device list.

The share is the phone's only way to the passphrase short of the 24 words: it accepts it from the
laptop because it approved the laptop itself, by the laptop's DRK as the exchange gave it, and keeps
the words only once they give the generation's check value and approval public key (§ 3.11). The
instance carries the share without reading it, and checks only what it can: who shares with whom,
under which generation, by which approvals, signed by whom — and a device that didn't approve the
phone is refused (`409 not_the_approver`). Once the phone says it holds the generation, the device
list shows it, and nobody shares with it again.

### 6.11 Starting over

A start over replaces the account's passphrase: when it is lost — no device holds it and the words
are gone — or must be replaced — a revoked device, or someone the user no longer trusts, holds
it. The device that starts over sets the next generation and becomes the account's new root of
trust; the user's other devices, if any, are approved again from it; the archive is erased.

Here the user's laptop was stolen, the old tablet is nowhere to be found, and the 24 words are
lost; they sign in on a new device: "I no longer have my devices or my words". Later they find the
tablet, which still holds generation 1.

```mermaid
sequenceDiagram
    participant N as New device
    participant I as IdP
    participant T as Old tablet (generation 1)
    Note over N: "Your saved history will be erased. A device you still have will warn you, and can come back with a code typed here"
    N->>I: POST /api/history/start-over
    I-->>N: 201 {id, created_at, ready_at}
    Note over I: the laptop and the tablet, approved, are told (start_over_requested) — nobody answers
    Note over N: "If none of your devices is used for 7 days, you can finish here on <ready_at>"
    Note over N,I: a week in which neither the laptop nor the tablet is used
    N->>N: the password typed again; 24 new words → a salt, HAK, check value, approval key
    N->>I: PUT /api/history/key {generation: 2, salt, check_value, approval_public_key}
    I->>I: one write: the key replaced, the archive erased, generation 1's passphrase approvals and every key share dropped, the request used
    N->>I: POST /api/keys/devices/:N/approvals {by: passphrase, generation: 2, signature}
    N->>I: PUT /api/keys/devices/:N/history-key {generation: 2}
    Note over N: shows the 24 new words
    N->>I: POST /api/keys/devices/:laptop/revoke — N is approved, the laptop no longer is
    T->>I: GET /api/history/key
    I-->>T: {generation: 2, …, set_by_device: N}
    Note over T: N is no device it approved: it refuses generation 2, saves nothing,<br/>and warns "Your history was reset from a device you haven't approved."
    Note over T: the user, who did start over, asks to be approved on the tablet: it shows a code
    T->>I: POST /api/keys/devices/approval-requests
    Note over N,T: the code typed on N, the handshake of § 6.10 the other way round: N approves T, T approves N
    N->>I: POST /api/history/key-shares {recipient_device_id: T, generation: 2, …}
    I->>I: T approved under generation 2 — by N, which its own new words approve
    I-->>T: WS history_key_ready {device_id: T}
    T->>I: GET /api/history/key-shares
    T->>T: from N, which it approved itself; the words give generation 2's check value and approval key
    T->>I: POST /api/keys/devices/:T/approvals {by: passphrase, generation: 2, signature}
    T->>I: PUT /api/keys/devices/:T/history-key {generation: 2}
    Note over T: N approved from here on: added to the tablet's conversations (§ 6.2)
```

The new device isn't approved under generation 1, so it starts over through a request (§ 3.12):
the laptop and the tablet, approved, are told, and the request waits until neither has been used
for a week. Whoever stole the laptop and goes on using it keeps the request waiting — the date the
new device shows keeps moving — and could cancel it: a password change ends every session, the
laptop's with them, and it can then neither be used nor cancel anything. Should the tablet turn up
during that week, it is told too, and it is the better way back: approve the new device from it
with a code (§ 6.10), which keeps the history, and withdraw the request.

Setting generation 2 takes a password typed in the last 10 minutes, and erases the archive
(§ 3.8): what was saved under the lost words could no longer be opened. Once its new words
approve it, the new device is the account's one approved device: it revokes the stolen laptop,
which no generation approves any more. The new device becomes the
account's new root of trust — its new words approve it — and every approval made under
generation 1's key goes with that generation, so no old device is approved any more, and none can
take a share — until a device holding generation 2 vouches for it: an approval one device gave
another by its DRK outlives the generation, so an old device whose handshake partner is approved
again is approved through it. The old tablet can't confirm generation 2's approval key, and sees a generation set
by a device it never approved: it refuses the generation and warns — staying in the app, its
conversations and its own copy kept, saving and deciding nothing, under a banner offering the
code, the new words, or a start over of its own. On the new device it is "from before", never a
new device. Putting it back follows the
usual rule (§ 3.10): the tablet, which lacks the current passphrase, asks; the new device, which
holds it, answers. The two approve each other's DRK: N's approval makes the tablet approved under
generation 2 — what the instance checks before it carries the share —, and the tablet's own
approval of N is what it accepts the share by. Typing the new words on the tablet does the same
without a share (§ 6.4).

Until then, the new device treats the tablet as any device it hasn't approved: in a conversation
both are in — one a contact started since — it commits the tablet's leaf out (§ 3.4), and adds it
back once it is approved again; the messages in between come back from the archive once the
tablet holds the new words.

A reset the user didn't make reads the same on the tablet, and is answered the other way: the
setter isn't the user's, so it is never approved — that would hand it the account's
conversations and its new words —, and the way back is a start over from one of the user's own
devices, which then becomes the root of trust in its place.

---

### 6.12 Replacing the words

A device holding the current passphrase replaces it — Settings → Devices, "Replace my words" —
when a revoked device, or someone the user no longer trusts, saw the words. It is a start over's
first half (§ 6.11) from a device the account already trusts, followed by a re-archive: the
history this device holds is saved again under the new words, so it isn't lost as a start over
loses it.

```mermaid
sequenceDiagram
    participant D as Device holding generation n
    participant I as IdP
    participant P as A handshake partner
    participant O as Another device of the account
    Note over D: "Replace my words": what changes, what can't come back; the password, typed in the last minutes
    D->>D: 24 new words → salt, HAK, check value, approval key; kept as pending, marked for a re-archive
    D->>I: PUT /api/history/key {generation: n+1, …}
    I->>I: one write: the key replaced, the archive erased, older passphrase approvals and every share dropped
    D->>D: the pending words kept, a re-archive due; the new words shown
    D->>I: POST approvals {by: passphrase, generation: n+1} · PUT …/history-key {generation: n+1}
    D->>I: POST /api/history/key-shares (to P, § 3.11)
    I-->>P: history_key_ready — P holds n+1 by itself
    loop the local copy, a conversation at a time, 50 entries a batch
        D->>D: each message as one entry (its latest text, its attachments' keys), its reactions; sealed under n+1 (§ 7.3)
        D->>I: POST /api/history/messages {generation: n+1, entries}
        D->>D: the cursor moves past what was taken
    end
    Note over O: holds n: "Your words were replaced on <D>" — a code typed on D, or the new words
```

The words, the generation and the erasing write are a start over's, but with no request and no
wait — the device is approved under the generation it replaces, so the instance sets the next one
at once, and ends any other device's open start over request with it (§ 3.12) —, under the same
rules: the password typed in the last minutes before anything is minted, the words pending until the IdP
took them, a conflict or a refusal leaving nothing behind, generations only moving forward — and
only over the generation this device holds: another device's replacement landing first is a
conflict, never a generation replaced unread. What it adds:

- **The archive is brought onto this device first.** Before anything is minted, the device
  restores the current generation's archive into its own copy — refusing while its copy isn't
  read back yet, or a restore under that generation is still due —, so what is erased is what it
  now holds: only what never reached the archive can be lost.

- **The re-archive** is due from the moment the new key is the account's — recorded with it, so
  a reload or a lost answer resumes it — and runs in the background, one tab of the device at a
  time, a conversation at a time, paced, each batch an idempotent upsert, a cursor kept after
  each one the IdP takes. Each message is one entry — its latest text, its attachments' keys, an
  `edited` mark —, and its reactions one snapshot entry (§ 7.3): the counts as this device holds
  them, its own reaction marked, no other reactor named. It stops
  for good once another generation is in force; it never uploads under one the device doesn't
  hold. It saves what this device holds: a message only another device read doesn't come back,
  nor an edit's history beyond the message's latest text.
- **The other devices**: a handshake partner of the replacing device receives the new words as
  any share (§ 3.11). Any other holds generation n, refuses n+1 and waits on its reset page,
  told the words were replaced on that device when it is one it found approved — "reset from
  another device" otherwise —, and comes back with a code typed on it, or the new words. The
  setter's name is the instance's word (§ 2): a lie gets nothing approved, as no device holding
  n+1 answers for a setter that didn't set it.
- **The old words** give no key in force: they open no entry — the archive holds only n+1's —,
  and approve nothing, as the IdP dropped the older passphrase approvals.

### 6.13 A start over someone else asked

Someone who has the user's password signs in on a device of their own and asks to start the
history over. The user's laptop, approved and in use, is told, and cancels it.

```mermaid
sequenceDiagram
    participant X as Thief's device
    participant I as IdP
    participant L as Laptop (approved)
    X->>I: POST /api/history/start-over
    I-->>X: 201 {id, created_at, ready_at: a week after the laptop's last use}
    I-->>L: WS start_over_requested {request_id, device_id: X, display_name: "Chrome on Windows", ready_at}
    X->>I: PUT /api/history/key {generation: n+1, …}
    I-->>X: 403 start_over_not_ready {ready_at}
    X->>I: POST /api/keys/devices/:L/revoke
    I-->>X: 403 approval_required
    X->>I: POST · DELETE /api/history/messages · DELETE /api/sessions?keep=current
    I-->>X: 403 approval_required, each
    Note over L: "Someone asked to start your history over from Chrome on Windows" — "Cancel — it wasn't me"
    L->>I: DELETE /api/history/start-over/:id — no password asked
    I-->>L: 204
    I-->>X: WS start_over_cancelled {request_id, reason: cancelled}
    X->>I: PUT /api/history/key {generation: n+1, …}
    I-->>X: 403 start_over_required
```

Each refresh of the laptop's token pushed the request a week further anyway; the cancel ends it.
The thief can ask again, 3 times a day, each told to the user's devices. What ends it is a new
password: a reset link (`identity-provider/specs/auth.md § 7`, "Changing the password") ends every
session of the account, the thief's with them, and the laptop then revokes the thief's device.

An account none of whose approved devices is used for 7 days is the thief's to start over (§ 2):
their device becomes the one approved device, and the user's devices find their history reset by a
device they never approved (§ 3.9). The way back is the same password change — the thief's device
is signed out and can't sign in again —, then a start over from one of the user's devices, a
request that matures a week after the thief's device was last used.

---

### 6.14 Joining a conversation without a sibling

A device comes into a conversation that already has a group by one of its own devices adding it
(§ 6.2) or, when none does, by itself: an MLS external commit (RFC 9420 § 12.4.3.2) from the
group's newest GroupInfo (§ 5), as Wire does. Nobody else has anything to do, or needs to be
online. Here Alice lost her only phone and typed her 24 words on a new laptop; after a start over
(§ 6.11), or a code typed on a device that isn't in the conversation, it goes the same way.

```mermaid
sequenceDiagram
    participant L as Alice's laptop
    participant I as IdP
    participant B as Bob
    Note over L: in (§ 3.9) — the words typed, approved
    Note over L: the DM with Bob is in its list, and it holds no group for it
    L->>I: GET /api/keys/devices
    Note over L: no other device of Alice's signed in and used in the last hour: no minute to leave it
    L->>I: GET /api/mls/groups/:id/group-info
    I-->>L: {epoch: 4, group_info}
    L->>L: the tree: the lost phone there, the laptop not — the external commit adding its leaf
    L->>I: POST /api/mls/groups/:id/commits {epoch: 5, commit_blob, group_info}
    I->>I: an external commit, from a session naming an approved device (§ 5)
    I-->>L: 201
    L->>L: keeps the group, checks every leaf of its tree (§ 3.4)
    I-->>B: WS mls_commit
    B->>I: GET /api/mls/groups/:id/commits?since=4
    B->>B: applies it, checks the laptop's leaf as any leaf met (§ 3.4)
    B->>B: the laptop's words approval, under the key the phone's leaf carries: proven, no line
    Note over L,B: they read each other from epoch 5 — what came before, the archive brings back (§ 6.4)
```

- **Who.** A device that is in (§ 3.9): approved by a code, by the words, or by its own start
  over. The onboarding gate keeps any other out of the app, and the instance takes an external
  commit only from a session naming a device approved under the current history key (§ 5): someone
  with only the password can't come into the user's conversations this way.
- **Which conversations.** Each of its list it holds no group for, but those the user was removed
  from; nothing is sent while none is missing. One with no GroupInfo has no group yet: its first
  send founds it (§ 6.5). Otherwise the GroupInfo's tree decides. With no leaf of the account, the
  account is yet to be added, and a member's add brings it in with a Welcome: the device joins
  nothing. A leaf naming this very device is an add made for it whose Welcome is on its way: it
  leaves that Welcome a minute, then joins all the same. Otherwise — the account's devices there,
  this one not — it joins.
- **When.** At each start, when the socket comes back and when the conversation list changes.
  While another device of the account, approved, is online — signed in and used in the last hour,
  the device list's `last_active_at`, which an open app moves at each token renewal —, the device
  leaves it a minute, from when it found the conversation missing, to add it by Welcome (§ 6.2);
  then it joins.
- **How.** The external commit adds the device's own leaf, the credential its KeyPackages carry; it
  is posted at the epoch it opens, with that epoch's GroupInfo. Taken, the device keeps the group
  and checks every leaf of its tree as a Welcome's; then the rules of a group held take over: its
  siblings missing are added, a leaf of its own account not approved — the lost devices', after a
  start over — is committed out (§ 3.4, § 3.9). A `409` — another commit took the epoch: another
  of the user's devices joining at the same moment, say — reads the newer GroupInfo and builds
  again, five times at most, then waits for the next try. A refusal for good — a device not
  approved (`403 approval_required`), no longer a member (`403`), no such conversation (`404`) —
  stops it for the page load. Anything else — no answer, a session that hasn't named its device
  yet — is tried again after 5 s, 15 s, a minute, 5 minutes, then every 15 minutes.
- **An answer lost.** The instance may have taken a commit whose answer never came, and building
  another would put a second leaf of the device in the group. After a `409` or no answer, the device
  reads the log at that epoch first: its own commit there, it keeps the group; another's, the epoch
  was lost; none, it posts the same commit again at the next try. A Welcome reaching it meanwhile
  settles that commit first.
- **A device stuck on a commit of its own.** Its commit is the log's next one, and it kept nothing to
  merge it with (§ 6.2, "A commit's answer lost") — a client from before that rule, a state never
  saved: the group it holds can't move again. Once the instance shows a GroupInfo, the device lets
  its copy go and joins by an external commit at once, waiting for no Welcome nor sibling; a try that
  fails is tried again as any join. Only its own commit at the very next epoch leads there: one it
  can't apply for any other reason, a refused one included, leaves the group as it is — a refusal
  must not end in a join. Nor does a commit another tab of the same device made, which that tab saved
  with its state: a join from the tab behind would put out the leaf the other uses. Its leaf from
  before goes with the join when it carries the same signature key; otherwise it stays, unused,
  until the device is revoked (§ 6.6).
- **Its messages.** One written in a conversation the device hasn't joined yet waits ("sending")
  and goes once the device is in, by a Welcome or by itself; it fails only when the join is refused
  for good. The user sees nothing new: no screen, no step.
- **One at a time.** One join of a conversation at a time, in that conversation's turn with the
  device's other changes to its group (§ 6.2).

**What the members do.** They apply the external commit as any commit, through the usual catch-up,
and check the newcomer's leaf as any leaf met (§ 3.4). An external commit may remove leaves, which
RFC 9420 § 12.4.3.2 leaves to the application to accept: openmls removes a leaf carrying the
joiner's own signature key, and the client's joins remove nothing else. One removing a leaf of
another account than its joiner's, or naming no account, is refused before it is merged, as an
invalid commit.

- **The proof.** A newcomer of another account is proven by its leaf's approvals against what the
  group holds (§ 3.4, "A newcomer's approvals"): the words of the newest generation the account's
  leaves there carry, a code from a device of the account still there, or a leaf of its own from
  before, over the same DRK. Proven, nothing shows: a device approved by the words or by such a code
  comes back silently, before it holds the words or after, and so does one that left its copy of the
  group and joined again.
- **The line.** Not proven, each member's device adds to that conversation, once, "⚠ Alice is now
  writing from a new device." — the account's display name, as the conversation names people.
  Pressing it shows: "This happens when Alice gets a new phone or reinstalls Pīna'i without their
  old devices. If you weren't expecting it, check with them another way — a call, in person:
  someone else may be using their account." No button, and nothing else on screen. Every member
  derives it from the commit and the tree, so all see the same line. It is the device's own entry
  in the timeline, dated by the commit's `created_at`, kept with its decrypted messages and never
  archived; one per commit — a commit applied again, or a reload, adds none.
- **When it never shows.** For a sibling's add (a Welcome, not an external commit), a founding,
  on the joiner itself, and on the devices of the newcomer's own account: there, a device not
  approved is announced and committed out (§ 3.4, § 3.9).

The group brings no past messages: the archive does after the words or a code (§ 6.3, § 6.4,
§ 6.10), nothing after a start over.

## 7. Wire formats

### 7.1 MLS leaf credential

Inside every leaf's `BasicCredential` (Section 3.4 JSON).

### 7.2 Canonical signed bytes

The IdP's attestation of a DRK (§ 3.2), a DRK's signatures over its
device's HPKE key (§ 3.3), over each of its leaf keys (§ 3.4) and over the
session naming it, an approval of a device (§ 3.9), a key share (§ 3.11)
and an archive entry's associated data (§ 7.3) are all over UTF-8 lines, each ended by
`\n` (a literal newline, 0x0A) but the last. Every field is written
exactly so:

- `actor_uri`: the account's actor URI, exactly as `/userinfo` answers
  `actor_uri`;
- `device_id`: a lowercase hyphenated UUID;
- keys: standard base64, with padding;
- `expires_at`: RFC 3339 in UTC, to the second — `2027-05-14T12:00:00Z`,
  no fraction —, the text `GET /api/keys/devices` lists as
  `attestation_expires_at`;
- `kid`: as the instance's JWKS names the key;
- `generation`: the history key's generation in decimal ASCII digits, with
  no sign and no leading zero — `1`, `12`;
- a share's `enc` and `ciphertext`: standard base64, with padding.

No field holds a newline, so the lines split one way only.

The leading tag keeps a signature from ever verifying as another use of
the same key; a change to the fields needs a new tag.

What the IdP signs in `POST /api/keys/devices`:

```
IDP-ATTEST-v1\n
<actor_uri>\n
<device_id>\n
<base64(drk_pub)>\n
<expires_at as YYYY-MM-DDThh:mm:ssZ>\n
<kid>
```

What a device's DRK signs over its HPKE key:

```
PINAI-DEVICE-HPKE-v1\n
<actor_uri>\n
<device_id>\n
<base64(hpke_public_key)>
```

What a device's DRK signs over each of its MLS leaf signature keys — the
credential's `leaf_binding`, the key the LeafNode's `signature_key`:

```
PINAI-LEAF-BINDING-v1\n
<actor_uri>\n
<device_id>\n
<base64(leaf_signature_public_key)>
```

What a device's DRK signs to name it on a session
(`PUT /api/sessions/current/device`, `identity-provider/specs/auth.md § 1`,
"Sessions and devices"), `sid` the session's id as the access token's
`sid` claim carries it — a lowercase hyphenated UUID:

```
PINAI-SESSION-DEVICE-v1\n
<actor_uri>\n
<device_id>\n
<sid>
```

What an approval signs — by another device's DRK, or by the generation's
approval key; stored by the instance and carried in the approved device's
leaves (§ 3.4) —, `device_id` and `drk_public_key` the approved device's:

```
PINAI-DEVICE-APPROVAL-v1\n
<actor_uri>\n
<device_id>\n
<base64(drk_public_key)>
```

What a key share's HPKE seal binds as its `aad`, `device_id`s the sending
and the receiving device's:

```
PINAI-HISTORY-SHARE-v1\n
<actor_uri>\n
<sender_device_id>\n
<recipient_device_id>\n
<generation>
```

What an archive entry's AES-256-GCM seal binds as its associated data
(§ 7.3), `conversation_id` and `id` the entry's, each a lowercase
hyphenated UUID:

```
PINAI-ARCHIVE-v1\n
<conversation_id>\n
<id>
```

What the sender's DRK signs: the `aad`'s five lines, then the seal's two
halves, as they are sent in `POST /api/history/key-shares`:

```
PINAI-HISTORY-SHARE-v1\n
<actor_uri>\n
<sender_device_id>\n
<recipient_device_id>\n
<generation>\n
<base64(enc)>\n
<base64(ciphertext)>
```

### 7.3 History archive entry (POST `/api/history/messages`)

```json
{
  "generation": 2,
  "entries": [
    {
      "id": "<uuid; a message's direct_messages.id, an edit's derived from its ciphertext>",
      "conversation_id": "<uuid>",
      "ciphertext": "<base64-std>",
      "nonce": "<base64-std, 12 bytes>",
      "client_message_id": "<optional>"
    }
  ]
}
```

An edit is an entry of its own: its `id` is a UUID (version 8) made of the
SHA-256 of the edit's MLS ciphertext, the bytes every device holding it
sees, so each device archives an edit under the same id, once.

`generation` names the history key's generation the entries were sealed
under: an upload under any other generation is `409 stale_history_key`
(§ 3.8). `ciphertext` is the AES-256-GCM encryption, under HAK with `nonce`, of
the client's archive entry as JSON — a message (its text, its attachments' keys, an `edited` mark),
an edit or a reaction —, its associated data the
`PINAI-ARCHIVE-v1` bytes of § 7.2 for the entry's `conversation_id` and
`id`. A restore rebuilds them from the ids the entry comes back under and
files the entry there only: an entry the instance moved to other ids
fails its tag and is skipped as damaged (§ 6.4).

**A reaction snapshot** (a replacement's re-archive, § 6.12) is an entry of its own, one per
message with reactions: `kind: "reaction-snapshot"`, its `target_message_id`, and
`[{ emoji, count, reacted }]` — the counts the device held, `reacted` its own user's reaction,
no other reactor named. Its `id` is keyed, so the instance can't recompute it from what it sees:
a version-8 UUID made of the first 16 bytes of `HMAC-SHA256(key, "<conversation_id>\n<message_id>\nreactions")`
(ids lowercased), `key = HKDF-SHA256(ikm = HAK, info = "pinai/rearchive-entry-id/v1")`, no salt,
32 bytes — stable under one generation, another under the next. A restore takes it as the base
of that message's reactions, the latest one by the entry's own `created_at` when there are
several; named reaction entries dated after that `created_at` apply on top, those dated at or
before it are counted already — only their ids are kept, so a later decrypt adds nothing. A
message the restoring device holds decrypted keeps its own reactions. The JSON includes a
domain-specific replacer for `Uint8Array` fields (attachment AES keys
+ nonces) so they round-trip through serialization.

### 7.4 JWKS rotation handling

The IdP's JWKS at `/.well-known/jwks.json` publishes one or more
EdDSA keys. Each leaf credential's `idp_att.kid` names which key
signed it. When a peer fails to verify a signature:

1. The peer invalidates the cached JWKS for that issuer — at most once
   a minute per issuer, so forged leaves can't make it hammer an honest
   one.
2. The peer refetches and retries the verification once.
3. Permanent failure rejects the leaf.

A fetch gives up after 10 seconds, and an issuer whose fetch failed is not
asked again for a minute: its leaves are left unchecked meanwhile, and
checked when next met (§ 3.4).

When the IdP rotates its signing key, the **old key remains in JWKS
for at least the longest active-attestation lifetime** (1 year by
default — same as `attestation_expires_at`). This is the same rule
the IdP follows for JWT-signing-key rotation, just with a longer
horizon. Existing attestations remain verifiable through their
natural expiry; clients renew through the normal 30-day window;
new attestations use the new key.

### 7.5 Commit Note (inbox `Create{Note}`, `mlsKind: commit`)

A commit stored here goes to each remote member's inbox as a signed
`Create{Note}`, the proposer its actor:

```json
{
  "type": "Note",
  "mediaType": "application/mls",
  "mlsKind": "commit",
  "context": "<conversation_id>",
  "content": "<base64 MLS Commit>",
  "mlsEpoch": 4,
  "mlsGroupInfo": "<base64 MLS GroupInfo of epoch 4>",
  "mlsGroup": { "name": "Weekend trip", "nameAt": "…", "members": [ … ] }
}
```

`content` is a member's commit or an external one, as § 5 "Delivery
Service rules" reads them; `mlsEpoch` is the epoch the commit takes in the
log, `mlsGroupInfo` the GroupInfo of that epoch, both required. A Note
without them, whose `mlsGroupInfo` isn't non-empty standard base64, or whose
`content` is no such commit, is refused `400`. `mlsGroup`
is a group's roster (`identity-provider/specs/groups.md § 7`), left out for a
DM. The receiving instance stores the commit at `mlsEpoch` and keeps the
GroupInfo as § 5 "Delivery Service rules" says.

---

## 8. Storage architecture summary

```mermaid
flowchart LR
    subgraph client ["Client (per device)"]
        IDB["IndexedDB (pinai-e2ee:#lt;actor URI#gt;)<br/>one per account, encrypted at rest"]
        IDB --- meta["meta:<br/>device_id + AES-GCM key"]
        IDB --- ident["mls_snapshot:<br/>openmls KV state +<br/>leaf signing keys +<br/>its last commit to each group"]
        IDB --- att["device_attestation:<br/>DRK and HPKE private halves<br/>+ IdP signature"]
        IDB --- pass["recovery_passphrase:<br/>24 words + the generation held<br/>+ the HAK derived for its salt,<br/>words pending, newest generation seen"]
        IDB --- trust["device_trust:<br/>handshake partners (device id,<br/>DRK, HPKE key) and their<br/>approvals of it, devices seen,<br/>devices found approved<br/>(device id, root key),<br/>revocations seen"]
    end
    subgraph server ["Server (Postgres)"]
        UD["user_devices:<br/>+ attestation and HPKE key cols"]
        KP["key_packages:<br/>per-device stash"]
        DM["direct_messages:<br/>mls_ciphertext"]
        MC["mls_commits"]
        MG["mls_group_infos:<br/>each group's newest GroupInfo"]
        MW["mls_welcomes"]
        HM["history_messages:<br/>opaque archive"]
        HK["history_keys:<br/>generation, salt, check value,<br/>approval public key"]
        DA["device_approvals:<br/>signatures over root keys"]
        AR["approval_requests:<br/>the handshake's opaque messages"]
        KS["history_key_shares:<br/>the words sealed for<br/>one device each"]
        SO["start_over_requests:<br/>a device not approved asking<br/>to set the next generation"]
    end
    att -.->|attests| KP
    pass -.->|derives| hist
    hist -.->|encrypts to| HM
    HK -.->|salts the derivation of| hist
    pass -.->|sealed for another device into| KS
```

Two persistence boundaries:

- **Client IndexedDB** holds everything the device needs to decrypt
  messages and prove its identity to peers, and what it keeps of the
  account's devices so the instance can't take it back (§ 3.9): the
  devices it approved in a handshake with the keys the exchange gave, the
  approval of it the one it asked made, the devices it has seen, those it
  found approved with their root keys, the newest generation it has seen,
  the revocations it has seen. Every blob is encrypted
  under a per-device non-extractable AES-256-GCM `CryptoKey` so that
  full IDB extraction by an attacker without script execution in the
  user's origin yields nothing useful. Each account signed in on a
  browser has its own databases and its own device key, so to the IdP
  two accounts sharing a browser are two devices, and signing in as
  one never erases the other's. Each web app — each origin — has its
  own storage too, so two web apps in one browser are two devices, each
  named on a session of its own under the browser's
  (`identity-provider/specs/auth.md § 1`, "Sessions").
- **Server Postgres** holds opaque material only — MLS ciphertexts,
  base64'd KeyPackages, encrypted history archive entries, the history
  keys' salts, check values and approval public keys (none of them
  secret), public attestation columns, the approvals' signatures, the
  approval handshake's messages (public by design: SPAKE2 messages reveal
  nothing of the code) and the key shares (sealed for each recipient's
  HPKE key, whose private half never leaves its device). Read access to
  the database yields no plaintext message content and no passphrase.

The same per-device AES-GCM key encrypts the Zustand `persist`
middleware's message-plaintext cache — that way the cache (used for
"don't blank conversation history on page reload") shares the same
threat model as the rest of the IDB content.

---

## 9. Open questions and known limitations

- **Server-side KeyPackage signature validation.** The server doesn't
  currently re-verify that an uploaded KeyPackage's embedded leaf
  credential signature chains back to a registered DRK. Peer clients
  do this verification when a foreign leaf surfaces in their MLS
  state, so the security-critical path is covered; server-side
  validation is defense-in-depth and requires pulling `openmls` into
  the server crate.
- **Background streaming of large archives.** The restore page pulls
  pages serially. For users with very large histories this is
  noticeable; a progressive streaming UI is a future enhancement.
- **A commit that never reaches an instance.** Commits are sent once, best effort, and members
  catch up only from their own instance's log. A commit lost to a network failure leaves that
  instance's members who joined before it unable to read anything sent after it, until they are
  removed and added back. Its roster only covers the commit that outruns a Welcome.
- **A message more than five commits behind.** A device that applies six
  or more commits before a message sent ahead of them can't decrypt it
  (§ 6.3); only the history archive can bring it back, from a device of
  the user's that did read it.
- **Out-of-band fingerprint verification.** No user-facing UI for
  comparing device attestations out of band: contacts trust the user's
  instance's attestation (§ 2, "Trust ceiling"), the user's own devices
  their approvals. An opt-in verification surface would be additive.
- **The line where nothing is wrong.** A contact's device shows the line (§ 6.14) for every
  device that comes back after a start over: nothing in the conversation can prove it. It also
  shows, rarely, for a device the user did approve, when the conversation holds no proof of it:
  its code came from a device that never was in that conversation, or the words were replaced
  from a device not in it, so no leaf there carries the generation it holds. The line asks the
  contact to check another way; the user's own devices show nothing.
- **Two tabs of one device.** Each holds the groups in memory. A tab can't apply a commit the other
  made — it is the device's own —, so it stays behind in that conversation until it
  reloads: past five epochs the others stop reading what it sends, and it reads nothing written
  since the commit.
- **A join's answer lost, then a reload.** A device that reloads before it
  could read the log after an external commit with no answer (§ 6.14) has lost
  that commit's keys: if the instance took it, the device finds a leaf of its
  own in the tree, leaves the Welcome it takes it for a minute, and joins
  again. The first leaf stays, unused, until the device is revoked (§ 6.6).
