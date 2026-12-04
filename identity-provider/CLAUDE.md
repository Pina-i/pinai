# CLAUDE.md — identity-provider

## What is Pina'i?

Pina'i is a self-hostable, federated, open-source Discord alternative built on ActivityPub,
developed under the GitHub organisation `Pina-i`.

This service is **Layer 2** of a three-layer architecture:

| Layer | Where | Role |
|---|---|---|
| 1 | `pina-i/web-client`, `pina-i/desktop-client` | React + Vite, Electron |
| **2** | **`identity-provider/` ← this service** | OIDC, DMs, friends, ActivityPub federation |
| 3 | `chat-server/` | Community servers, JWT validation only |

Layers 2 and 3 are subtrees of the `pina-i/pinai` monorepo; the clients are repositories of their
own.

Shared crates (JWT utils, HTTP Signatures, ActivityPub types, federation transport) live in
`crates/` at the monorepo root.

---

## What this service does

A single self-hostable Rust service that bundles:

1. **OIDC Provider** — user registration, authentication, JWT issuance
2. **Messaging Backbone** — friend graph, private DMs over WebSocket
3. **ActivityPub Federation** — federation with other identity-provider instances

A user's permanent identity is expressed as `alice@idp.alice.com`. This identity is portable
across all chat servers in the network.

---

## Tech stack

| Layer | Technology |
|---|---|
| Language | Rust (stable) |
| Web framework | Axum + Tokio |
| Database | PostgreSQL via SQLx |
| Auth protocol | OIDC / OAuth2 (Authorization Code + PKCE) |
| Token format | JWT (RS256, Ed25519) |
| Federation protocol | ActivityPub (W3C standard) |
| Inter-server auth | HTTP Signatures |
| Real-time | WebSockets + Redis (Streams + pub-sub) |
| Object storage | RustFS (S3-compatible) |
| Containerization | Docker / Docker Compose |

---

## Workspace structure (Cargo)

The service is hexagonal, as `.claude/skills/rust-backend-architecture` describes, which applies to
every Rust change: layers as crates, each organised by bounded context (`auth`, `identity`,
`profile`, `settings`, `social`, `messaging`, `e2ee`, `presence`).

- **`domain`** — entities, value objects, the rules, the port traits, typed errors; the in-memory
  fakes and each port's contract suite behind `test-utils`.
- **`application`** — one use case per flow, holding `Arc<dyn Port>`s.
- **`infrastructure`** — the outbound adapters: SQL, other instances, mail, object storage,
  WebSocket push, push notices and sealed messages to the devices' relays, the presence bus.
- **`api`** — the inbound ones: every route, the inbox (`api::inbox`: the three inbound checks,
  then each activity to its use case), the WebSocket's upgrade and read loop (`api::ws`), the
  background timers and relays (`api::background`), the push notices' queue among them.
- **`app`** — the composition root: `Config`, `Application::build(config, listener)`, which wires
  everything by hand and starts the background tasks, and `run_until_stopped`; the binary
  `idp-server`. Its `tests/api` are the end-to-end journeys.

One crate sits beside the layers: `connections`, the registry of the accounts' live connections.
The WebSocket's two adapters share it — `api::ws` registers a connection and writes its frames out,
`infrastructure::realtime` pushes to an account's connections — so it lies below both, and carries
frames without knowing what they say: the pushed events are `infrastructure::realtime::events`,
what a client sends `api::ws::frames`.

```
identity-provider/          # the Cargo workspace is the monorepo's, at the repo root
├── crates/
│   ├── domain/             # idp-domain — entities, value objects, port traits, domain errors
│   ├── application/        # idp-application — use cases over the ports
│   ├── infrastructure/     # idp-infrastructure — port adapters: SQLx, Redis (`broker`: the
│   │                       #   event streams and the presence bus), S3 (`storage`), AP delivery +
│   │                       #   WebFinger, signed downloads and claims, blob tokens, JWT and HTTP
│   │                       #   Signature verification, device attestation and Ed25519
│   │                       #   signature checks, WebSocket pushes and their wire format, the
│   │                       #   peers' presence polls and streams, the sign-in, sign-up and
│   │                       #   second-factor stores, Argon2, TOTP, token signing, SMTP mail,
│   │                       #   the pushes to the devices' relays and the HPKE sealing of a
│   │                       #   message for a phone (`push`);
│   │                       #   `MIGRATOR`
│   ├── api/                # idp-api — Axum routes (the inbox, the actor documents and
│   │                       #   WebFinger included), the sign-in pages (`templates/`,
│   │                       #   `assets/`), the `/ws` upgrade and read loop, DTOs,
│   │                       #   `ApiError`, the CORS and trace layers, background sweeps, the
│   │                       #   presence bus relay and polls
│   ├── app/                # idp-app — `Config`, `Application` (the composition root), the
│   │                       #   session keys, the `idp-server` binary; `tests/api`: the journeys
│   ├── connections/        # idp-connections — the live connections by account, each a queue
│   │                       #   of frames; knows neither the wire format nor any rule
│   └── dev-inject-data/    # seeds a development instance with accounts (`make alice-seed`)
├── migrations/             # SQLx migrations (numbered, applied on startup)
├── specs/                  # Feature specifications (see routing table below)
├── docker/
│   ├── Dockerfile
│   └── Dockerfile.dev
└── keys/                   # JWT signing keys (gitignored)
```

`compose.yaml` and `.env.example` live at the repo root, as the root `CLAUDE.md` explains.

### Dependency direction (no cycles)

```
domain  ──► (no internal deps)
application ──► domain
infrastructure ──► domain, connections
api     ──► application, domain, connections
app     ──► every crate (composition root)
connections ──► (no internal deps)
```

> The inbox dispatches friendship activities to `application::social`, MLS application
> messages to `application::messaging`, MLS commits and Welcomes to `application::e2ee`, and
> `Update{Person}` to `application::profile`.

---

## API endpoints

| Endpoint | Description |
|---|---|
| `GET /.well-known/openid-configuration` | OIDC Discovery document |
| `GET /.well-known/jwks.json` | Public keys for JWT validation |
| `GET /.well-known/webfinger` | ActivityPub actor discovery — an account of this instance only |
| `GET /users/:handle` · `GET /actor` | The account's `Person` (name, inbox, `icon`, the instance key) · the instance's `Application` actor, whose key signs inter-instance requests |
| `POST /users/:handle/inbox` | Peers' activities: signature, `Digest` and actor binding checked first; `Follow`/`Accept`/`Reject`/`Undo{Follow}`, MLS `Create`/`Update{Note}`, `Update{Person}`, and a group's changes — `Add`, `Remove`, `Leave`, `Update{Group}`, `Update{Membership}` — taken only from an entitled maker, through a member's inbox, when newer than this copy's stamps; otherwise 202 and ignored, 400 when malformed. A 1:1 `Create`/`Update{Note}` from an actor the owner doesn't admit is 403 `Message could not be delivered`; a `Follow` from an actor the owner blocked is 202 and dropped. A Welcome from someone the owner doesn't admit is 403 (a 1:1's, or a group's when the owner isn't a member yet); a group Note that would bring the owner into a group from such a sender, or with someone they blocked in it, is 202 and dropped, as is one for an owner no longer in the group. A group Note's `mlsGroup` changes this instance's copy only where its stamps are newer, its name counted as none when it is no `GroupName`; one listing more than 50 members is 400 |
| `GET /users/:handle/outbox` · `/followers` · `/following` | Always empty collections: nothing is published, and friend lists are not public |
| `GET /authorize` | Authorization endpoint (code + PKCE `S256`). The client is the URL of its document, fetched and kept (`identity-provider/specs/auth.md § 1` "Clients"). A client whose document can't be had or breaks a rule, or a `redirect_uri` it doesn't list, is answered here, on the "This app couldn't be verified" page (401 / 400); a bad flow goes back to the client with `error` and `state`. A live session cookie — a browser session used in the last 90 days, its cookie then set again — gets a code at once for an app its account signed in to with the password (`client_sign_ins`), else the instance's own `/login` page, naming the app, carrying the request and the optional `theme` / `motif` the client is painted in. `prompt=login` always shows the login page (the desktop app sends it at each sign-in; any client before a sensitive action) |
| `GET /login` · `GET /verify-email` · `GET /login/totp` · `GET /signed-out` | The sign-in pages, rendered here (askama, no inline script, a strict CSP, `no-store`): the instance's name, description and facts beside the form, and under it — on every page these render, the invitation's doorway too — "↳ Source", `SOURCE_URL` in a new window; errors arrive as codes and only known codes have words; "← Another home" goes back to the client with `error=access_denied`. A link with no request left, or a gone ticket, says the sign-in expired (`identity-provider/specs/auth.md § 1` "The sign-in pages"). On an invite-only instance, "invite only" beside the form, and `/login` has no Sign in / Register tabs: `?tab=register` shows the sign-in form (`identity-provider/specs/auth.md § 6`). On an open one, the Sign in tab has "Forgot password?" beside the Password label |
| `GET /forgot-password` · `POST /forgot-password` | "Forgot your password?", open instances only (`Registrations::allow_reset_by_mail`; an invite-only one answers the page "No password reset by mail here", `404`). The GET is the login page opened on the reset request, as `/assets/sign-in.js` folds the Sign in tab in place (the tabs and the password away, the address kept, "Send reset link →", "← Sign in", the tab's title following). The POST (403 from another site; the request carried and checked as `/login`'s) answers "Check your email" — "If {email} has an account on {domain}, a reset link is on its way…" — the same words and timing whatever the address: the handler only queues it (`api::background::ResetRequests`, 256 waiting, drops warned once a minute at most; per-client limits are the proxy's), and `serve_reset_requests`, beside the sweeps, runs `RequestPasswordReset` once answered, until the server has answered its last request, then drains until the instance's ten seconds to stop are up. A link goes to an account confirmed or admitted, admins included, never one still to confirm its address; 5 an hour per account, counted from the rows; the mails, 60 then one every 6 seconds for the whole instance (`infrastructure::email::ResetMailBudget`, its refusals warned about once a minute by count); a link whose mail failed withdrawn, and the open link it replaced — mailed or an admin's — given back; it replaces the open link, an admin's included; open 30 minutes, mailed as `{issuer}/r/{token}`. The address is in the answers' pages only, never in a URL nor a log; what is no address shows the request again (`400`, `invalid_email`); "send it again" (`again=1`) shows the request once more, the address in its field, nothing sent (`identity-provider/specs/auth.md § 7`) |
| `GET /assets/{path}` | The pages' stylesheet, script, fonts, motifs and grain, built into the binary, kept a day |
| `GET /i/{token}` | An invitation's doorway, rendered here like the sign-in pages (strict CSP, `no-store`, `Referrer-Policy: no-referrer` — its URL holds the token): "You've been invited by {inviter's display name} to join {instance}.", the description, "This link lets one person create an account and expires in {N days / hours}", **Continue** to `/i/{token}/sign-up`, "Only the admins of {domain} make invitations". Anything but an open invitation — unknown, used, revoked, expired — is one `404` page, "This invitation can no longer be used. Ask the person who sent it for a new one." (`identity-provider/specs/auth.md § 5`) |
| `GET /i/{token}/sign-up` · `POST /i/{token}/sign-up` | The invitation's sign-up form (display name, email, password; the same headers but the sign-in pages' `Referrer-Policy: same-origin`, so the form posts its `Origin`; the POST refused 403 from another site). The account is created admitted, `invited_by` the invitation's admin, the invitation spent — one transaction, so two sign-ups racing on one link create one account — and no code is mailed. With the official web app known (`WEB_APP_ORIGIN` overrides its address): a browser session and the web app remembered in `client_sign_ins`, then `303` to `{web app}/?instance={domain}` (`no-referrer`), whose `/authorize` then gets a code at once. Without one — or should that sign-in fail —: the "Your account on {instance} is ready" page (`no-referrer`). A broken rule or a taken address shows the form again (`400`); an invitation spent meanwhile, the `404` page |
| `GET /.well-known/nodeinfo` · `GET /nodeinfo/2.1` | NodeInfo 2.1: `software.name` `pinai`, `software.repository` from `SOURCE_URL`, `openRegistrations` (`REGISTRATIONS=open`), `usage.users.total` (counted at most a minute ago), `metadata.nodeName` / `nodeDescription`: the text in force — what an admin saved, else `INSTANCE_NAME` / `INSTANCE_DESCRIPTION`; `metadata.gifs` `{ provider: "klipy", apiKey }` from `KLIPY_API_KEY`, left out unset (`identity-provider/specs/identity.md § 6`) |
| `POST /login` | The login form, refused 403 when posted from another site: the request checked again (401 / 400), 10 guesses per email then 1/min, an unknown email costs a decoy hash check. A code + session cookie, or on to `/verify-email` (a code is mailed — an address neither confirmed nor admitted, `SignInAccount::needs_code`) or `/login/totp?ticket=`. A refusal shows the form again, rendered in the answer — `401` `invalid_credentials`, `429` `rate_limited` —, the email kept in its field (in the page only, never a URL), the password not |
| `POST /token` | `authorization_code`: code exchange (single use, spent even when refused) for access + refresh + ID token, 1 h; a code whose session ended is `invalid_grant`; the tokens belong to the client's session under the browser session the code was issued under — its live one there, else a new one (`Sessions::open_under`, one live per browser session and client, its `authenticated_at` the browser session's) —, or, for a native client staying signed in (`offline_access`), to an app session of its own (`Sessions::open_app`) — both opened under the account's lock, the browser session read again there, so a password reset or a sign-out elsewhere committed meanwhile leaves the code `invalid_grant`. `refresh_token`: rotates the token — access + the next refresh token, no ID token; a rotated one presented again past its 60 s grace ends the session (`reuse`). `Cache-Control: no-store`. The access token's `aud` is this instance, its `client_id` the client (RFC 9068), its `sid` its session, its `auth_time` the password last typed on that session. `unsupported_grant_type`, `invalid_client`, `invalid_grant` |
| `POST /revoke` | RFC 7009: `client_id`, `token` (a refresh token). Ends the token's session only (`sign_out`) — how the desktop app signs out, and how a web app whose storage was wiped gives up the session naming its old device before signing in again silently; the browser session it signed in through, and that browser's other web apps, are left alone. `200` for an unknown or another client's token too; `400` without a token, `401` for a malformed `client_id` |
| `GET /logout` | Ends the browser session and every web app's session under it — their tokens refused at once, their WebSockets closed with `1008`; a desktop app session lives on — and drops the cookie; back to `post_logout_redirect_uri` only when the named `client_id`'s document lists it exactly, else `/signed-out` |
| `GET /clients/desktop.json` · `GET /clients/mobile.json` | The official desktop and mobile apps' client documents, as every instance describes them (`domain::auth::official_clients`: "Pīna'i desktop", "Pīna'i mobile"; `io.github.pina-i:/callback`, native, `offline_access`) |
| `GET /userinfo` | The account (handle, `address`, `actor_uri`, name, avatar, pronouns, bio, `email_verified` — `false` for an admitted account too —, `totp_enabled`, `admin`), its `settings` document, and `privacy: { contact_policy }`. A token outliving its account is `401 invalid_token` |
| `PATCH /api/profile` | Bearer-auth. Every field on every save: `display_name` a name people read of 1–50 characters, `pronouns` ∈ {he, she, non-binary} or empty, `bio` ≤ 190 or empty; `400` names the rule broken. Answers the new userinfo; the friends are told (`friend_profile_updated` here, `Update{Person}` elsewhere) |
| `PATCH /api/settings` | Bearer-auth. Replace the account-settings sections the body names (`{ appearance: {…} }`), keep the others; returns the merged document and pushes it to the user's sessions as `settings_updated`. Read back on `GET /userinfo` (`settings`). Device-scoped settings never reach the IdP — see `identity-provider/specs/profile-and-settings.md § 2` |
| `PUT /api/avatar` | Replace the avatar (raw image bytes; 1 byte–2 MiB; jpeg/png/webp/gif): stored, shown, then the other types removed; its URL `{issuer}/avatars/{user_id}.{ext}`, cache-busted with `?v=<unix_secs>`; the friends are told |
| `DELETE /api/avatar` | Clear the avatar, then remove its images; the friends are told |
| `GET /avatars/{file}` | An avatar, `{user_id}.{ext}`, to anyone — no cookie, no bearer —, streamed from the private avatars bucket; the query (`?v=`) ignored. `Content-Type` from the extension, `Cache-Control: public, max-age=86400`, `nosniff`, `Cross-Origin-Resource-Policy: cross-origin`. A name no avatar has (`domain::profile::AvatarFile`), or no such image, `404` (`identity-provider/specs/profile-and-settings.md § 1` "Avatar storage") |
| `GET /api/profiles?actor=<actor URI>` | Bearer-auth. The profile card: `actor_uri`, `display_name`, `avatar_url`, `pronouns`, `bio`, `friends_since` (RFC 3339 or null). An account here for anyone here; one elsewhere, from `remote_actors`, only for an accepted friend or an active co-member — any other is `404 User not found`, cached or not. A cache over 24 h old is answered and rediscovered in the background |
| `POST /register` | JSON self-registration `{ display_name, email, password }`: `201` with the account, its handle derived from the display name, a code mailed, no session. `400` names the rule broken (a name people read of 1–50 characters, an address, 8-byte passwords) or `Email already registered` — whatever its case, races included. On an invite-only instance, `403 invitation_required` before anything else: nothing created, nothing mailed (`identity-provider/specs/auth.md § 6`) |
| `POST /register-and-login` | The register tab's form (403 from another site): the same, carrying the OIDC request on to `/verify-email`; a broken rule goes back to `/login?tab=register&error=<code>`; on an invite-only instance, to `/login?error=invitation_required`, nothing created |
| `POST /verify-email-and-login` | The mailed code: 5 guesses a code, counted under a row lock; the right one confirms the address, issues an auth code + session, redirects to `redirect_uri`. An admitted account (`SignInAccount::needs_code` false) is never signed in by a code: no code tried, no session, on to `/login?notice=no_code_needed` |
| `POST /verify-email/resend` | The code page's "Send a new code" form: another code, then the page again with `notice=code_resent`, or `error=too_many_codes` past 5 codes in 10 min — a sign-in on the unconfirmed address counts too; on to `/login` once confirmed, or, mailing nothing, for an admitted account (`notice=no_code_needed`) |
| `POST /dev/send-test-email` | Development instances only: a signup mail with a fixed code, to check SMTP |
| `POST /login/totp` | The code page's form: the authenticator's code — good once, for a step later than the last used — or a recovery code, against the ticket the password step opened (5 attempts, reserved atomically). An auth code + session, or back with `error=<code>`, or `/login?error=ticket_expired` / `ticket_exhausted` |
| `POST /api/admin/invitations` | An admin's bearer (`401` without one, `403` for a member). No body. `201 { id, link, expires_at }`: `link` = `{issuer}/i/{token}`, open 7 days, the token in this answer only. On an open instance, `409 registrations_open`: people sign up themselves there |
| `GET /api/admin/invitations` | An admin's bearer. The open invitations, newest first: `id`, `created_at`, `expires_at`, `created_by: { display_name }`; used, expired and revoked ones are not listed. Open instances too, for the links left from before |
| `DELETE /api/admin/invitations/{id}` | An admin's bearer — a member is `403` whatever the id. Revokes an open invitation: `204`; anything else `404` |
| `GET /api/admin/members` | An admin's bearer (`401` without one, `403` for a member). Open and invite-only instances alike. The accounts admitted or with their address confirmed — not a sign-up still to confirm —, the most recently active first: `[{ id, display_name, admin, last_active_at, online }]` — the display name only, never a handle or an address; `last_active_at` the latest use of a live session (RFC 3339, `null` when signed out everywhere); `online` the presence board reads it `online`, `away` or `dnd` (`identity-provider/specs/auth.md § 4` "The members list") |
| `POST /api/admin/members/{id}/password-reset` | An admin's bearer, a recent password (`401 insufficient_user_authentication` otherwise, checked with the token), then `403` for a member whatever the id. No body. `201 { link, expires_at }`: `link` = `{issuer}/r/{token}`, open 24 hours, the token in this answer only; the member's open link replaced. An unknown account, one still to confirm its address, or a malformed id `404`; an admin `409 admin_account` — admins recover through `ADMIN_EMAIL` / `ADMIN_PASSWORD`. Open and invite-only instances alike (`identity-provider/specs/auth.md § 7`) |
| `GET /api/admin/intro` | An admin's bearer (`401` without one, `403` for a member). Open and invite-only instances alike. `200 { name, description }`: the instance's name and description in force, as written — each `null` for the default (the domain, no description) (`identity-provider/specs/auth.md § 4`) |
| `PUT /api/admin/intro` | An admin's bearer, no recent password; `403` for a member whatever the body. Body `{ name, description }`, both keys required, each a string or `null`: trimmed, a blank one the default, 40 and 90 characters at most (`400` names the rule broken; a body that is no such object — not JSON, a key missing — is `400` too, once the caller is an admin). Saved in `instance_intro`, then in force at once over `INSTANCE_NAME` / `INSTANCE_DESCRIPTION` — the pages, NodeInfo, the next reset mail —, held in memory so no visitor's request reads it; `200` with the text saved, as the `GET` answers it. Logged with the admin's id (`identity-provider/specs/identity.md § 6`) |
| `GET /r/{token}` · `POST /r/{token}` | A reset link's page, rendered like the sign-in pages (strict CSP with `form-action 'self'`, `no-store`, `Referrer-Policy: same-origin` so the form posts its `Origin`; the POST refused 403 from another site). An admin's link: "Set a new password" for {member's display name}, the new password and its confirmation (`autocomplete="new-password"`, `minlength="8"`), "Your password goes to {domain}, never to Pīna'i". One mailed to the account (`ResetBy::Mailbox`): "Choose a new password", "For {email}. This link works once.", New password with a strength meter, "Repeat it", "Set new password", "Every device signed in to {domain} is signed out, and signs in again with it.". The POST, in one transaction: the link spent (guarded `UPDATE … RETURNING`, so two submissions change it once), the password set, every unrevoked session of the account ended (`password_reset`) and its open second-factor tickets closed — then the sessions' sockets closed with `1008`; the second factor stays on. Then, whichever the link, "Your password is changed. Sign in with it." (`no-referrer`), with a link to `{web app}/?instance={domain}` when the web app is known: no session, no cookie, no consent — a link forwarded by its owner must not sign anyone into the owner's account. A broken rule or a confirmation that differs shows the form again (`400`), nothing typed echoed. A link unknown, used, replaced or expired is one `404` page (`no-referrer`), "This link can no longer be used.", then, on an open instance, "Ask for a new one with "Forgot password?" on the sign-in page." with a link to the web app when known, on an invite-only one "Ask an admin of {domain} for a new one." (`identity-provider/specs/auth.md § 7`) |
| `POST /api/totp/enroll` | Bearer auth, a recent password; once the account has a history key, a session whose device is approved under it (`403 approval_required`, `domain::e2ee::may_act_beyond_the_password`). Start TOTP enrollment — returns `{ secret_base32, provisioning_url }` |
| `POST /api/totp/enroll/verify` | Bearer auth; once the account has a history key, a session whose device is approved under it (`403 approval_required`), checked again here. The first code: in one transaction the secret committed, its step recorded, the enrollment forgotten and 10 one-time recovery codes minted and returned |
| `POST /api/totp/disable` | Bearer auth + a current, unused TOTP code. Clears the secret, its last step, the recovery codes and any enrollment in one transaction |
| `POST /api/totp/recovery-codes/regenerate` | Bearer auth + a current, unused TOTP code. Replaces the user's 10 recovery codes |
| `GET /api/users/search?q=&limit=` | Bearer. Finding people by name, in two sections: `server`, this instance's accounts confirmed or admitted, never the caller; `groups`, other instances' accounts that are active members of a `group` the caller is an active member of, each with `group`, the name of the latest group the two share (`null` unnamed). A person: `actor_uri`, `address`, `display_name`, `avatar_url`, `relation` — the first that holds of `blocked`, `friend`, `request_received`, `request_sent`, `none`, from the caller's side (`domain::social::Ties::standing`) — and `friendship_id`, with `request_received` only. Accents and case never matter on either side (`unaccent`, then lower case): the display name starting with `q`, then holding it, then — `server` only — the handle holding it; then by folded name, then actor URI. Someone with no address is left out. `q` trimmed, then 2–100 characters — combining marks not counted toward the 2, counted toward the 100 — and no control character, else `400`; taken literally; `limit` per section, 20 by default, 1–50. Nothing asks another instance (`identity-provider/specs/identity.md § 7`) |
| `GET /api/users/lookup?address=` | Bearer; 60 a caller then one a second (`429 too_many_requests`, `api::LookupLimiter`). One person by exact address, in the search's shape (`actor_uri`, `address`, `display_name`, `avatar_url`, `relation`, `friendship_id`). `address` trimmed, read by `InstanceOrigin::sought` (a bare name or this instance's domain in any case is local, a leading `@` dropped): `400` only for what is no address at all; a local name no handle could be is `404`. Local: the account by handle, confirmed or admitted — the caller's own too —, answered with its own address and the relation read with it (`PeopleSearch::local`), else `404 No account at this address`. Remote: resolved on its instance every time (`RemoteActors::resolve`, never the cache) and remembered, answered with the address as looked up, the name and avatar as held once asked, and the relation read after (`PeopleSearch::ties`); no such account `404 No account at this address`, an instance that doesn't answer or may not be asked `502`, whatever the cache holds (`identity-provider/specs/identity.md § 7`) |
| `POST /api/friends/request` | Send a friend request. Body: `{ address }` — local, or `Follow` to a remote IdP (sent in the background: an unreachable peer never fails the request). Both sides start `pending`. 502 when the target's instance fails to answer the WebFinger resolution. 400 `Unblock this user first` to someone the caller blocked; a target who blocked the caller never hears of it, while the caller's side stays `pending` as for any unanswered request |
| `GET /api/friends/incoming` | Pending friend requests |
| `POST /api/friends/:id/accept` | Accept a request; mints the DM conversation and sends `friend_accepted` (local) or `Accept{Follow}` with `conversationId` (remote) |
| `DELETE /api/friends/:id/reject` | Decline a pending request, silently. Clears the requester's side: their row (local) or `Reject{Follow}` (remote) |
| `DELETE /api/friends/:actor_uri` | Unfriend (`actor_uri` percent-encoded; 404 when not a friend). Deletes both sides — the friend's row plus a refresh-only `friend_removed` (local) or `Undo{Follow}` (remote). The DM conversation is kept |
| `GET /api/friends` | Accepted friends, local and remote, each with `since`: when the friendship was accepted on this side |
| `PATCH /api/privacy` | Bearer-auth. Body `{ contact_policy }`: `everyone` \| `friends_and_groups` (default) \| `friends` — who may message the account; 400 otherwise. Enforced with the blocks by one rule, one refusal (`identity-provider/specs/social.md § 2`) |
| `GET /api/blocks` | The caller's blocked actors, newest first (`actor_uri`, `display_name`, `avatar_url`, `blocked_at`). Private to the blocker, never federated |
| `POST /api/blocks` | Block an actor. Body: `{ actor_uri }`; idempotent, 204. Ends the friendship as an unfriend — or a decline, for a request they sent — would. 400 for one's own URI, an invalid one, or past 1000 blocks. `blocks_updated` to the caller's sessions |
| `DELETE /api/blocks/:actor_uri` | Unblock (`actor_uri` percent-encoded); 404 when not blocked. Restores nothing. `blocks_updated` to the caller's sessions |
| `POST /users/:handle/inbox` | ActivityPub inbox (Follow/Accept/Reject/Undo{Follow}/Create{Note,MLS}/Update{Note,MLS}/MLS commits+welcomes) |
| `GET /users/:handle` | ActivityPub actor profile (JSON-LD) |
| `GET /ws?token=<jwt>&last_event_id=` | WebSocket upgrade (DMs + presence + events); 401 plain text for a bad token or an ended session. Closed with `1008` when the session it was opened under ends. Replays the durable events after `last_event_id` first. Frames: `heartbeat` (→ `heartbeat_ack`), `set_presence`, `typing_start` (active members only, 1/s), `send_dm`, `watch_conversation` / `unwatch_conversation` |
| `POST /api/dm` | Send a DM. A local recipient's approved phones are sent it sealed by a push, as for every new message — a group's, one delivered from elsewhere — but the sender's own and a `dnd` account's (`identity-provider/specs/push.md § 6`). Body carries `mls_ciphertext` (base64, mandatory after Phase 3); creates conversation if first message; supports `attachment_ids` (orphans, or ids linked to the caller's own `federation_status = 'failed'` message, which move over), `reply_to_id` and `client_id` (echoed on the sender's `new_dm`). 403 `You blocked this user`, or `Message could not be delivered` for a local recipient who doesn't admit the sender — checked before the DM is opened. 502 when an address not cached here can't be resolved on its instance. A remote DM's delivery outcome lands in `federation_status`; a failure (a remote refusal included) is pushed to the sender as `dm_delivery_failed` |
| `GET /api/dm` | List conversations (`kind`, `name`, `members[]` with `avatarUrl`, `unread_count` — blocked senders left out —, `last_message_at`, `last_message_sender`, `removed_at`). A group the caller was removed from and hasn't cleared is listed as it stood then, with `removed_at` set and nothing unread. No plaintext preview — clients compute it from the decrypted MLS stream |
| `GET /api/dm/:conversation_id` | Conversation history, newest first — up to their removal for a member removed from a group, until they clear it. Items tagged `kind: message`; with `include=events`, a group's changes too (`kind: event`), those its reader saw happen; also pushed live as `group_event` (keyset cursor `cursor_created_at` — RFC 3339, as `created_at` is returned — plus `cursor_id`; `limit` ≤ 100, default 50) — every row carries `mls_ciphertext`; marks as read on initial load |
| `GET /api/dm/:conversation_id/messages/:message_id` | One message of the conversation, as its history row (`kind: message`, `sender_display_name`), member-gated as the history — a removed member up to their removal; `404` for anyone else, and for a message not of that conversation. Never marks the conversation read: what a phone woken by a push too large to carry the message reads it by (`identity-provider/specs/direct-messages.md § 4`, "One message") |
| `POST /api/dm/:conversation_id/read` | Mark the conversation read (Bearer): `204`, or `404` for a conversation the caller is not a member of |
| `PATCH /api/dm/:message_id/edit` | Replace the row's `mls_ciphertext` and stamp `edited_at`; sender-only. In a 1:1, the same two 403s as `POST /api/dm` |
| `POST /api/groups` | Create a group conversation (Bearer). Body: `{ name?, member_actor_uris[] }`, created in one step. Every `/api/groups/:id…` route answers 404 for a DM. Caller becomes admin; members join as `member`. Returns the group view; emits `group_created` WS to local members — remote members get theirs from their own IdP when it materialises the group off the `mlsGroup` snapshot of the first commit or Welcome to arrive. Client bootstraps MLS afterwards. At most 50 members, the creator included: 400 `A group holds at most 50 members`, before any invitee is looked up. Each invitee is resolved anew (local, or WebFinger on its own IdP — never the cache): 404 `User not found` with its `actor_uri` otherwise, 502 with it when that IdP fails to answer. 403 with the invitee's `actor_uri` — `You blocked this user`, or `Can't add this person` for a local invitee who doesn't admit the caller. Nothing written on any refusal |
| `POST /api/groups/:conversation_id/messages` | Send a message to a group (Bearer; member-gated). Body: `{ mls_ciphertext, reply_to_id?, attachment_ids? }`. Persists one row, then fans the ciphertext out to every other member — local via WS, remote via signed AP `Create{Note}` (`mlsKind: application`) carrying the `mlsGroup` roster, so a member whose Welcome was lost still gets the conversation. |
| `GET /api/groups/:conversation_id/members` | List members with `role` (`admin`/`member`) + `displayName`/`avatarUrl` (Bearer; member-gated). |
| `POST /api/groups/:conversation_id/members` | Add a member (Bearer; **admin-gated**). Body: `{ actor_uri }`; 409 when already a member, or `The group is full: it holds at most 50 members`; the same 404 and two 403s as `POST /api/groups`. Emits `member_added`. MLS key delivery happens separately via the welcome the client posts. |
| `DELETE /api/groups/:conversation_id/members/:actor_uri` | Remove a member (**admin-gated**) or leave (caller == target); the last admin cannot leave while others remain (409). `actor_uri` percent-encoded. Sets `left_at`; emits `member_removed`. A removed member keeps the group in their list as it stood, with its history up to then; one who leaves keeps nothing |
| `DELETE /api/groups/:conversation_id` | Clear a group the caller was removed from from their list: 204; 409 `Leave the group first` for an active member; 404 otherwise |
| `PATCH /api/groups/:conversation_id` | Rename a group (Bearer; any member). Body: `{ name }`, a name people read of 1–50 characters (`GroupName`; `400 Group name cannot contain invisible characters`…). Emits `group_renamed`. |
| `POST /api/groups/:conversation_id/members/:actor_uri/role` | Promote/demote a member (**admin-gated**). Body: `{ role: "admin" \| "member" }`; never the last admin (409). Emits `member_role_changed`. |
| `POST /api/attachments` | Upload up to 5 multipart files; returns orphan attachment IDs. A client-chosen `attachment_id` already taken answers 409 — an id is never written over |
| `GET /api/attachments/:id` | Returns a token-protected blob URL + metadata (Bearer auth) |
| `GET /api/attachments/:id/blob` | The actual byte fetch — token-authed; streams bytes through the IdP from the private object store, or for a remote attachment from the origin via a screened, signed download that follows no redirect and stops at the `byte_size` the origin announced |
| `GET /api/attachments/:id/content` | Inter-IdP source of truth for attachment bytes (HTTP-Signature auth); streams through the IdP after a membership check |
| `GET /api/presence?actors[]=` | Current presence snapshot: real for the caller, its friends and its conversations' members; anyone else reads `offline` |
| `GET /api/presence/stream?actors[]=` | Inter-IdP SSE stream for open conversations (HTTP Signature; 400 without `actors[]`): replays the last known states, then presence and typing — only of this instance's accounts the peer's accounts know, typing only in conversations with a member on the peer's instance |
| `POST /api/presence/batch` | Inter-IdP batch poll behind the friends lists (HTTP Signature). Body `{ actors[] }`; every actor answered in order — `offline` for whoever none of the peer's accounts knows and for other instances' actors |
| `POST /api/keys/devices` | Register/renew/rotate this device's IdP-attested DRK (Bearer-auth). Idempotent on `(device_id, drk_public_key)`. An optional `label: { name, kind, client }` — `name` a name people read of 1–100 characters (`identity-provider/specs/identity.md § 5`); `kind` laptop \| phone \| tablet \| unknown; `client` app \| browser (`DeviceLabel::from_client`; a label whose name, kind or client breaks its rule is `400` naming the rule, nothing stored; one of the wrong shape is axum's `422`) —, else the `User-Agent`'s (`DeviceLabel::from_user_agent`; `client` app on `Electron/`, browser on a known browser, else unknown). A new device takes the label it comes with; a known one's automatic name, kind and client are replaced only from a session that named that very device — every time by a composed label, only an unnamed one by the `User-Agent`'s — and kept from any other session (`BroughtLabel::write` → `LabelWrite` if-new / always, passed to `Devices::attest`). New row → first-time mint + `DeviceJoined` WS event, and a push notice to the approved devices' phones should it still wait two minutes on (`identity-provider/specs/push.md § 2`); same DRK → fresh `expires_at`; new DRK → rotation, which drops the device's approvals, those it signed and the key shares it sent or was sent in the same write; a new HPKE key, or one cleared, deletes the share it was sent. The attestation's times are whole seconds in UTC (`attestation_period`; the attester takes only an `AttestationExpiry`), so the expiry stored is the text signed. Optional `hpke_public_key` + `hpke_key_signature` (base64, 32 and 64 bytes): the device's HPKE key, signed by the DRK sent with it over `PINAI-DEVICE-HPKE-v1` canonical bytes (`UnverifiedHpkeKey::verified`, through the `Ed25519Verifier` port, alone makes the `SignedHpkeKey` that `Devices::attest` takes) — one without the other, or a signature that doesn't verify, → 400, nothing stored. A key brought replaces the one held; none brought keeps it on a renewal and clears it on a rotation (`Registration::hpke_key` → `HpkeKeyWrite` keep / set / clear; `identity-provider/specs/e2ee.md § 3.3`). The write is guarded on the device as read (unrevoked, the same DRK and HPKE key): one that changed meanwhile is read and decided again, up to 3 times. A session that declared its device (`PUT /api/sessions/current/device`) registers that device only: any other device id → 403 `device_mismatch` (`domain::e2ee::may_register`). A session that declared none registers a new device, or the same root key again; another root key for a device already registered — which drops its approvals — takes a session that named that very device (`403 device_required`, `Registration::may_come_from`). Returns the signature, kid, expiries, and the canonical bytes the IdP signed so the client can re-verify locally. A device id another account holds → 409; a revoked device → 403. |
| `POST /api/keys/packages` | Upload a batch of KeyPackages for one of the caller's devices (cap + lifetime enforced; the same 409 / 403 as registration); the same optional `label`, taken as registration takes it, from the calling session's device — decided by the use case (`BroughtLabel::write`), passed to `KeyPackages::stash` as a `LabelWrite` |
| `POST /api/keys/packages/claim/devices` | One KeyPackage of each of `actor_uri`'s unrevoked devices that has any, as `{ claims: [...] }`, so a contact's first add brings every device of theirs in. Asked, proxied, rate-limited, admitted and notified as `/claim` is; none at all → 409 |
| `POST /api/keys/packages/claim` | Atomically reserve one KeyPackage for `actor_uri` — of `device_id`, or of any unrevoked device with some left, named in the answer. Bearer requests for a remote `actor_uri` are sent to the target's IdP signed as the user; its 404 / 409 / 429 come back as they are, and a peer that fails to answer is 502. Bearer or HTTP-Sig; 60 claims then one a second per requester (429); peer requests for remote targets are refused (400). No KeyPackage left → 409. A claimer the account doesn't admit → 403 `Can't add this person`, before a package is taken (one's own packages always). A claim that leaves a device at the refill threshold, or finds none, pushes `key_packages_low` to the owner's live sessions, which top their own device up |
| `GET /api/keys/packages/status` | Per-device available KeyPackage counts + `needs_refill` flag |
| `GET /api/keys/devices` | List the caller's devices (Bearer-auth) — `device_id`, `display_name` — the shown name: `chosen_name` when set, else `automatic_name` (`Device::shown_name`, as every reader of a device's name answers it: the approval and start over pushes and lists) —, `automatic_name`, `chosen_name` (null when none), `kind`, `client` (app \| browser \| unknown), `paired_at`, `last_seen_at`, `revoked_at`, `signed_in` and `last_active_at` (a live session of it, and its last use), `attestation_expires_at` (when the device's DRK attestation expires, for renewal scheduling — the text the attestation signed), and what another device of the account needs to verify the chain JWKS → attestation → DRK → HPKE key itself: `drk_public_key`, `attestation_signature`, `attestation_kid`, `hpke_public_key`, `hpke_key_signature` (base64; `null` for a device with no DRK registered, or no HPKE key); `history_generation`, the history key's generation the device says it holds (`null` until it says) — the client compares it with the current one; `approvals`, oldest first, only those binding the listed `drk_public_key`: `{ by: "device", device_id, signature, created_at }` (`device_id` the approver) or `{ by: "passphrase", generation, signature, created_at }` — the client verifies each itself (`identity-provider/specs/e2ee.md § 3.9`). |
| `PUT /api/keys/devices/:device_id/history-key` | Bearer-auth. `{ generation }`: the device says it holds that generation of the account's history key, from its own session only — one that named this very device (`403 device_required` when it named none, `403 device_mismatch` when another); an unrevoked device of the caller's (`403` revoked, `404` another account's or unknown); the current generation (`409 stale_history_key`, none set yet included), all `domain::e2ee::may_report_history_key`. The write is checked again under the key row's lock (`check_history_generation`), and deletes the key share the device was sent. `204` |
| `PUT /api/keys/devices/:device_id/push` · `DELETE` | Bearer-auth, no recent password. `PUT { relay, token }`: where the instance sends the device's push notices — `relay` an absolute `https` URL (`http` on a loopback host only), no credentials, 512 bytes at most; `token` 1–512 printable ASCII without spaces, never logged (`400` naming the rule; axum's `422` without one) — replacing the one held; `DELETE` removes it, none held too. Only from the device's own session (`403 device_required` / `device_mismatch`), an unrevoked device of the caller's (`403` revoked, `404` otherwise) — `domain::e2ee::may_register_push`, decided under the device's row lock, which a revoke takes first. `204` (`identity-provider/specs/push.md`) |
| `POST /api/keys/devices/:device_id/approvals` | Bearer-auth, a session that named its device (`403 device_required`), unrevoked. `{ by: "device", signature }`: the session's device approves `device_id`, another unrevoked device of the account (`404` not the account's, `403` revoked, `400` itself), the signature its DRK's; `{ by: "passphrase", generation, signature }`: the session's own device (`403 device_mismatch` otherwise), under the current generation (`409 stale_history_key`, none set included), the signature its approval key's. Over the `PINAI-DEVICE-APPROVAL-v1` bytes for `device_id`'s DRK as held (`domain::e2ee::approval_bytes`); one that doesn't verify through the `Ed25519Verifier` port is `400`, a device with no DRK either side `409 no_root_key` — all `domain::e2ee::may_approve`. Stored one per approved device and approver; the write is guarded on the devices' DRKs, revocation and the generation as checked, under share locks, and decided again when they changed (up to 3 times). `204`, the same approval again too; only a new one pushes `device_approved { device_id }` to the account's sessions |
| `POST /api/keys/devices/approval-requests` · `GET` | Bearer-auth, a session that named its device. `POST`, no body: that device (with a DRK, `409 no_root_key` — `ApprovalRequest::open_for`) asks to be approved — `201 { id, expires_at }`, open 10 minutes, its open request closed (`approval_closed` for it); 10 an account an hour, counted under the account's lock (`429 too_many_requests`). Pushes `approval_requested { request_id, device_id, display_name }` to the sessions of the account's other devices — a session that named none hears no approval push —, and a push notice to the approved ones' phones (`identity-provider/specs/push.md § 2`). `GET`: the account's open requests, `{ requests: [{ id, device_id, display_name, approver_device_id, created_at, expires_at }] }` (`identity-provider/specs/e2ee.md § 3.10`) |
| `POST /api/keys/devices/approval-requests/:id/messages` · `GET …?after=` | Bearer-auth, a session that named its device. `POST { body }` (base64, 1–4096 bytes, opaque): `201 { seq }`; the first from another device than the one asking — a device with a DRK (`409 no_root_key`) — binds the request to it, under the request's row lock (`ApprovalRequest::may_post`), and pushes `approval_closed` to the devices left out (`ApprovalRequest::bystanders`); 12 a request (`409 approval_request_full`); pushes `approval_message { request_id, seq }` to the other side's sessions (`domain::e2ee::Audience`). `GET`: the messages after `after` (default 0) but the caller's, `{ messages: [{ seq, device_id, body, created_at }] }`, decided and read in one transaction (`ApprovalRequests::read`, `ApprovalRequest::may_read`): the two sides until the request is swept, ended or not; another device while it is open and unbound. A third device once bound `409 approval_request_taken`, before any other refusal; an ended request `410 approval_request_ended`; another account's or unknown `404`. Opening and posting share-lock the acting device's row while unrevoked, as a revoke takes it first: a device revoked meanwhile is refused (`403`), and what it opened or bound just before is closed by the revoke |
| `DELETE /api/keys/devices/approval-requests/:id` | Bearer-auth, a session that named its device: either side ends the request — while unbound, any device of the account. `204`, and `approval_closed { request_id }` to both sides' sessions (every device's while unbound). The same refusals as its messages. Requests are swept an hour after they opened (`api::background::sweep_approval_requests`) |
| `POST /api/keys/devices/:device_id/revoke` | Revoke the caller's device (Bearer-auth, a recent password); a device approved under the current generation only from a session whose device is approved too (`403 approval_required`) — a device nobody approved revokes only devices nobody approved, and itself; with no history key, any — decided on the account's devices, approvals and generation under the devices' row locks (`domain::e2ee::may_revoke`, `identity-provider/specs/e2ee.md § 3.12`): first the directory flag complementing MLS Remove commits — its KeyPackages are never claimed again — with its HPKE key cleared, the approvals it signed dropped, the key shares it sent or was sent and its push registration deleted, the approval requests it asks or answers closed — `approval_closed` to their other side — and its start over request cancelled — `start_over_cancelled` — in the same write, then its unrevoked sessions end (`device_revoked` — tokens, refresh tokens, sockets with `1008`), a web app's with the browser session above it and that browser's other web apps (`domain::auth::ending_with_device`) — its cookie would sign the device in again silently. A link takes the device's row as the flag does, so none names it after; revoking again ends what a revoke cut short left signed in. 404 for another account's device. |
| `PUT /api/keys/devices/:device_id/name` | Bearer-auth, no recent password — a name is no sensitive action. `{ name }`, the key required (axum's `422` without it): the name the user gives one of their devices (`chosen_name`), shown over its automatic one wherever the device is named; `null`, empty once trimmed, or the automatic name itself — against the one held as the write reads it (`Device::chosen_name_after`) — gives the automatic name back; any other a name people read of 1–50 characters (`identity-provider/specs/identity.md § 5`; `ChosenName::or_none`, `400` naming the rule). Revoke's rule (`domain::e2ee::may_rename`, which is `may_revoke`; `identity-provider/specs/e2ee.md § 3.12`): a device approved under the current generation only from a session whose device is approved too (`403 approval_required`) — a device nobody approved renames only devices nobody approved, and itself; with no history key, any —, decided by the write under the locks a revoke takes (`Devices::rename`). `404` another account's or unknown, `403` revoked. No push: the other devices show it when they read the list again. `204` |
| `PUT /api/sessions/current/device` | Bearer-auth. `{ device_id, signature }`: the session — a web app's or an app's; a browser session names none — names the E2EE device it signed in, proving it holds the device's root key: `signature` the Ed25519 signature, in base64, by the root key the device registered over `PINAI-SESSION-DEVICE-v1\n<actor_uri>\n<device_id>\n<sid>` (`sid` the access token's), asked every time, the same device again included; one missing, malformed, by another key or over another session — or for a device with no root key — `403 device_proof_invalid` (`domain::auth::may_name_device`). Naming it ends that device's other session (`replaced`), under the device's row lock then the account's. 403 for a device not the caller's, or revoked; a session that names a device is never pointed at another: 403 `device_mismatch` (`domain::auth::may_link`), the same one again 204; 401 for a session ended since its token was checked. A device whose storage was wiped comes back from a new session: a web app revokes its own (`POST /revoke`) and signs in again, silently while the browser session lives (`identity-provider/specs/auth.md § 1`, "Sessions and devices") |
| `DELETE /api/sessions?keep=current` | Bearer-auth. Ends every session of the account but the caller's browser — the browser session it hangs under and its web apps, which would sign in again through its cookie anyway; the desktop app keeps its own only (`signed_out_elsewhere`, `domain::auth::ending_all_but`). Checked in this order: a live session (`401`), a recent password (`401 insufficient_user_authentication`), `keep=current` (`400`), then, once the account has a history key, a session whose device is approved under it (`403 approval_required`, nothing ended — `domain::e2ee::may_act_beyond_the_password`, read by the use case through `DeviceApprovals::trust`; `identity-provider/specs/e2ee.md § 3.12`); `204`. Without an approved device, a new password signs every device out, where the instance gives one (`identity-provider/specs/auth.md § 7`, "Changing the password") |
| `POST /api/history/messages` | `{ generation, entries }`: batch upload of encrypted plaintext archive entries (1–50), sealed under the history key's current generation — any other, or none set yet, is `409 stale_history_key`, checked again under the key row's lock as the entries are written, so a new generation set meanwhile erases them or refuses them. Then a session whose device is approved under it (`403 approval_required`, nothing stored — `domain::e2ee::may_act_beyond_the_password`, decided by the use case on the trust as read, the generation taken from that same read; the write checks the generation only, so a device revoked in between still saves that batch). No recent password. Only for conversations the caller is or was a member of (403); idempotent upsert on `(user_id, id)` — the first entry stored under a message id stays —, answering how many were new. |
| `GET /api/history/messages?after_id=&after_created_at=&limit=` | Keyset-paginated download of the user's encrypted archive `(created_at DESC, id DESC)`, 100 a page by default, at most 500; `next_cursor` is null only on an empty page. |
| `DELETE /api/history/messages` | Wipe the user's archive (Settings → Devices → Clear history backup). Bearer-auth, a recent password; once the account has a history key, a session whose device is approved under it (`403 approval_required`, nothing erased — `domain::e2ee::may_act_beyond_the_password`, decided by the use case on the trust as read). The erase then happens only under the generation that decision read, checked under the key row's share lock as an upload's is (`HistoryArchive::clear`): one set since is `409 stale_history_key`, what was saved under it kept; a device revoked in between still erases. No history key, nothing erased. `200 { deleted }`. The history key and its generation stay. |
| `GET /api/history/key` | The account's history key: `{ generation, salt, check_value, approval_public_key, set_by_device }` (base64 for bytes; `set_by_device` the device whose session set it, `null` only once its row is gone), `404` before the first. The check value is `HMAC-SHA256(key = HAK, message = "pinai/history-archive/check-v1")`; the approval public key is the Ed25519 public key whose 32-byte seed is `HKDF-SHA256(ikm = HAK, info = "pinai/device-approval/v1")`, with no salt — both the client's, never computed here (`identity-provider/specs/e2ee.md § 3.7`) |
| `PUT /api/history/key` | `{ generation, salt, check_value, approval_public_key }` (16, 32, 32 bytes; `400` otherwise), from a session that named its device (`403 device_required` otherwise), recorded as `set_by_device`: only the generation right after the current one, 1 when none (`HistoryGeneration::follows`) — a compare-and-set, so two devices setting the same one make one; the other is `409 history_key_conflict` with `current_generation` (0 for none). The very key held already is a retry: `204`, nothing written. Generation 1 takes no recent password, a later one does (`401 insufficient_user_authentication`) — `domain::e2ee::may_set_history_key` —, and is set at once from a device approved under the current generation, otherwise only through that device's own matured start over request: `403 start_over_required`, `403 start_over_not_ready` with `ready_at` (`domain::e2ee::may_replace_history_key`; the order: device, password, retry, conflict, approved, request). One transaction: the row replaced, the account's `history_messages` erased, the passphrase approvals of older generations dropped, the account's `history_key_shares` deleted, its open `start_over_requests` ended — the setter's used, any other superseded with `start_over_cancelled`. Everything past the recent password is decided by the write itself, under the history key's row lock, on the devices, approvals, request and sessions as they stand then: a setter revoked meanwhile, or whose approver was, writes nothing, and a use committed before the read counts. `204` |
| `POST /api/history/start-over` | Bearer-auth, a session that named its device (`403 device_required`), unrevoked, with a DRK (`409 no_root_key`), the account holding a history key (`409 no_history_key`), the device not approved under it (`409 already_approved`) — `StartOverRequest::open_for`. `201 { id, created_at, ready_at }`; the same device again `200` with its open request; one open an account (`409 start_over_pending`), 3 a day (`429 too_many_requests`), under the account's lock. No recent password. `ready_at = max(created_at, the latest last_used_at of a session of any device approved under the generation) + 7 days`, `created_at` when none is approved, computed at each read. Pushes `start_over_requested { request_id, device_id, display_name, ready_at }` to the approved devices' sessions, and a push notice to their phones (`identity-provider/specs/e2ee.md § 3.12`, `identity-provider/specs/push.md § 2`) |
| `GET /api/history/start-over` | Bearer-auth, a session that named its device. The account's open request, for its device and the approved devices (`403 approval_required` otherwise, its own ended request or not); with none open, the device's own latest one until swept: `{ id, device_id, display_name, created_at, ready_at, ended }`, `ready_at` as of now, `ended` `{ reason, at }` (`cancelled`, `withdrawn`, `used`, `superseded`, `revoked`, `approved`) or `null`; `404` when none |
| `DELETE /api/history/start-over/:id` | Bearer-auth, a session that named its device, no recent password: an approved device cancels the request, its device withdraws it, any other `403 approval_required` — decided again under the request's lock (`StartOverRequests::end`). `204`, and `start_over_cancelled { request_id, reason }` to the asker's and the approved devices' sessions. Ended `410 start_over_ended`, unknown `404`. A revoke of its device cancels it, an approval that makes its device approved ends it (`approved`); ended requests are swept a week after they ended (`api::background::sweep_start_over_requests`). Open requests never expire |
| `POST /api/history/key-shares` | Bearer-auth, a session that named its device (`403 device_required`): the sender. `{ recipient_device_id, generation, enc, ciphertext, signature }` (base64: 32 bytes, 1–1024, 64; `400` otherwise): the passphrase of the current generation (`409 stale_history_key`, none set included), sealed by HPKE for the recipient's HPKE key and signed by the sender's DRK over the `PINAI-HISTORY-SHARE-v1` bytes (`domain::e2ee::share_aad`, `share_signed_bytes`). All `domain::e2ee::may_share`: the sender unrevoked, with a DRK (`409 no_root_key`), holding the generation (`409 history_key_not_held`); the recipient another device (`400`) of the account (`404`), unrevoked (`403`), with a DRK and an HPKE key (`409 no_root_key`, `409 no_hpke_key`), not holding it (`409 history_key_held`); both approved under it — `domain::e2ee::approval_chain`, the stored approvals' structure, two links at most (`409 not_approved`); the recipient approved by the sender itself, `by: device` over the root key it holds — the one device a new device trusts before it holds the passphrase (`409 not_the_approver`); the signature verifying through the `Ed25519Verifier` port (`400`). One per recipient and generation: the first stored stays, another approver's `204` too. The write is guarded on the generation, both devices' DRKs, the recipient's HPKE key, both `history_generation`s, every device the approvals relied on name, unrevoked, and those approvals, under share locks (the devices first, in one order), and decided again when they changed (up to 3 times). `204`; only a new share pushes `history_key_ready { device_id }` to the recipient device's sessions (`identity-provider/specs/e2ee.md § 3.11`) |
| `GET /api/history/key-shares` | Bearer-auth, a session that named its device (`403 device_required`). That device's share under the current generation: `{ sender_device_id, generation, enc, ciphertext, signature, created_at }` (base64 for bytes), `404` when none waits |
| `POST /api/mls/groups/:conversation_id/commits` | Body `{ epoch, commit_blob, group_info }` (base64, neither empty, else `400`), `group_info` the GroupInfo of the epoch the commit opens. Only a commit a client makes, read from its clear header (`CommitBlob::kind`): a member's — an MLS `PrivateMessage` carrying a commit — or an external one — a `PublicMessage` from a `new_member_commit` sender; anything else, a join proposal among them, `400` `` `commit_blob` is not an MLS commit ``, nothing stored — a peer's commit Note the same (`400`, nothing mirrored). Append an MLS Commit at the next epoch (Bearer; active members only, 403) — right after the log's latest, 1 for the first (`Epoch::follows`). Returns `409` with the winning commit on epoch race, `409 epoch_not_next` with `next_epoch` at any other epoch; a peer's commit is kept at its epoch, deliveries arriving in any order; an unknown conversation is 404 at any epoch — a conversation exists before its MLS group. A stored commit's GroupInfo is kept as the conversation's when its epoch is later than the one held (`GroupInfos::keep`, one write) — never one whose commit lost its epoch —, a peer's commit's the same way. Pushed to every local member, sent to the remote ones with its `mlsGroupInfo` — a group's with its `mlsGroup` roster, so it lands even ahead of the Welcome that would bring the group there. An external commit — a device committing itself in — only from a session that named its device (`403 device_required`), approved under the current generation (`403 approval_required`; `domain::e2ee::may_commit_externally`, read through `DeviceApprovals::trust`); a member's commit takes no device, and a peer's isn't asked again |
| `GET /api/mls/groups/:conversation_id/commits?since=:epoch` | Catch-up: every commit `> since` in epoch order, 256 a page with `has_more` (Bearer; member-gated) |
| `GET /api/mls/groups/:conversation_id/group-info` | The conversation's newest GroupInfo, `{ epoch, group_info }` (base64): what a device with none of its account's devices left in the group joins it by, with an external commit (Bearer; active members only, 403; an unknown conversation 404). `404` `no GroupInfo is held for this conversation` while it has no group |
| `GET /api/mls/welcomes?device_id=:uuid` | Atomically claim every pending Welcome targeted at the calling device (Bearer; per-device to keep multi-device users from racing each other) |
| `POST /api/mls/welcomes` | Hand a Welcome bundle to the sender's IdP for delivery (Bearer-auth as the sender). Body: `{ recipient_actor_uri, recipient_device_id, conversation_id, welcome_blob }`. Sender and recipient must both be active members (403) — a Welcome never changes membership. A 1:1's to a local recipient who doesn't admit the sender → 403 `Can't add this person`. Server routes off `recipient_actor_uri`: **local** → insert into `mls_welcomes` + `MlsWelcomeReady` WS push; **remote** → signed AP `Create{Note}` (`mlsKind: welcome`) to the recipient IdP's inbox, answering a nil `id`. For a **group**, the outbound Note carries an `mlsGroup` roster snapshot so the recipient's IdP materialises the conversation and emits `group_created`. The client never branches on local-vs-remote — it always hands the welcome to its own IdP. |

---

## Spec files **IMPORTANT**

This service's specifications live in `identity-provider/specs/`. Platform-wide specs —
the architecture diagram and federation authentication — live in `specs/` at the repo
root; the root `CLAUDE.md` lists them. **Read only the file(s) relevant to your task.**

Spec paths are written from the repo root throughout, so a reference means the same
file wherever it is read from.

| File | Contents | Read when working on… |
|---|---|---|
| `identity-provider/specs/identity.md` | `users`, `remote_actors` and `instance_intro` schema, the remote actor cache and how a group's remote members are reached, what peers read of an account (WebFinger, the actor documents), the address and name formats, how the instance introduces itself (its name and description, NodeInfo), finding people (a person's `relation` to the caller, the search by name and its folding, the lookup by address) | Accounts, handles and display names, actor URIs and addresses, WebFinger, the actor documents, the instance's name and description, NodeInfo, the people search and lookup |
| `identity-provider/specs/auth.md` | OpenID Connect sign-in (clients, `/authorize`, `/login`, the session cookie, `/token`, tokens, logout, discovery), sign-up email verification, TOTP two-factor and recovery codes, admins and admitted accounts (the first admin from `ADMIN_EMAIL` / `ADMIN_NAME` / `ADMIN_PASSWORD`, the members list, the instance's name and description), invitations (the admin API, the `/i/{token}` pages, joining into the official web app), who can join (`REGISTRATIONS`: open or invite-only, what each needs to start, switching), password reset links (the admin API, the `/r/{token}` page, the one transaction that sets the password and ends the sessions) | Signing in, sessions, tokens, sign-up, email codes, the second factor, admins, the members list, invitations, open and invite-only instances, password resets |
| `identity-provider/specs/social.md` | `friendships` and `user_blocks` schema, a friendship's life (request, accept opening the DM, decline, unfriend), who can reach a user (the contact setting, blocks, the rule and where it is enforced) | Friend requests, the friends list, blocking, the contact setting |
| `identity-provider/specs/profile-and-settings.md` | Profile editing and avatar storage, the profile card (`GET /api/profiles`), `user_settings`, real-time profile propagation (`friend_profile_updated`, `Update{Person}`) | Profile fields, avatars, the profile card, account settings, profile federation |
| `identity-provider/specs/event-delivery.md` | Redis Streams vs pub-sub, federation delivery semantics (best-effort, each activity's recovery), reconnect and catch-up | The broker, the WebSocket replay, outbound ActivityPub delivery |
| `identity-provider/specs/direct-messages.md` | `conversations`, `conversation_members`, `direct_messages` schema, DM delivery (local + federated) and delivery failure, pagination, unread tracking, replies and reactions, editing | Anything touching DMs, conversations, messages, reactions, replies, unread counts |
| `identity-provider/specs/attachments.md` | `message_attachments`, the upload and download routes, the federation wire format, validation and limits | Attachments |
| `identity-provider/specs/groups.md` | Roles, the group routes, a member removed from a group, fan-out, a group's changes in its conversation (`conversation_events`), federated groups and their changes | Group conversations, membership and roles, group federation |
| `identity-provider/specs/presence.md` | Presence states (online/away/offline/dnd), typing indicators, Redis pub-sub channels, heartbeat, the presence board, cross-instance presence (batch poll, SSE stream, what a peer is told and what is taken from it) | Online status, typing indicators, presence propagation, inter-IdP SSE |
| `identity-provider/specs/e2ee.md` | MLS-based E2EE: the threat model (what the user's devices protect against their own instance, what they don't, starting over), per-device root keys the instance attests, their HPKE keys and the leaf binding of every MLS leaf, the key directory's tables and endpoints, the history passphrase in generations and the encrypted archive, device approvals and the code handshake's relay, key shares carrying the passphrase to approved devices, start over requests and who revokes or renames an approved device, the multi-device fanout, the MLS Delivery Service and wire formats, the canonical signed bytes | Anything touching message content, device keys, KeyPackages, the history key and archive, device approvals and approval requests, key shares, starting over, revoking devices, group commits/welcomes, a new or lost device |
| `identity-provider/specs/push.md` | Push notices: why the app names its relay, the devices' push registrations, when a notice goes and to whom, its fixed words, the relay protocol (Expo's message, a data-only one, the 4096-byte limit), the background queue; a new message sealed for each recipient's phone — when, who (not the sender, not `dnd`), what is sealed, the ids only when too large, the HPKE suite, `info`, `aad` and layout, the client fixture | A device's push registration, notices or messages sent to a phone, the relay, the sealing |

## Spec file modifications **IMPORTANT**

If specs file needs to be updated or created due to code modifications, feature implementation or deletion, ect... make the change accordingly taking care of explaining the globals principles and the different elements, then explain the different usecase scenarios. Use mermaid graph when possible.
Don't mention any "phase" development or what is currently being worked on. The specs should always reflect the final, stable state of the feature.

---

## Cross-cutting rules (always apply)

### Identity & addressing
- **`username`** = the handle: the display name in ASCII, lowercase, `_` between words (`UsernameChoice::derived_from`) + `_` + 5 of `a–z0–9` (e.g. "Hōkū" → `hoku_xk9mp`). Used for federation and `actor_uri`. **Never shown in the UI.**
- **`display_name`** = user input only, typed at sign-up (e.g. `Hōkū`): a name people read of 1–50 characters (`DisplayName`), not unique. **Only name shown client-side.** A peer's is taken within the same rules, or not at all.
- **A name people read** — a display name, a group's name, a device's names — goes through one rule, `domain::validation::readable_name`: trimmed, not blank (zero-width joiners alone are), no control nor invisible character, at most its type's length in characters (`identity-provider/specs/identity.md § 5`, "Names people read"). Checked as it comes in — typed, `ADMIN_NAME`, a peer's —, never as a display name or a group's name is read back.
- **Federated address format**: `username@domain` — **no** leading `@`; `/userinfo` answers it as `address`. Clients receive raw actor URIs in some WS events and normalise to this format via `actorUriToAddress()`.
- **`actor_uri`** is the universal federation key (e.g. `https://idp.alice.com/users/alice_xk9mp`).
- **Parsing** an address or an actor URI, or deciding whether one is local, goes through
  `domain::identity` — never `split('@')`, `starts_with("{issuer}/users/")` or path slicing. A bare
  name means a local account; our own domain matches in any case, and with its scheme's default
  port written out (`:443` on https, `:80` on http). An `ActorUri` is 2 KiB at most
  once normalised: every writer stores what it is handed. A handle (`Handle`: 2–32 of
  `a–z0–9_.` + `_` + 5 of `a–z0–9`) is derived from the display name at registration, never
  typed.

### Profile
- An inbound `Update{Person}` changes only its signer's own account, never one of this instance
  (`ReceiveProfileUpdate`), and keeps only a name, an `http(s)` avatar URL, pronouns and a bio
  within `PublicProfile::within_limits` — every friend's client loads that URL. The `summary`
  is HTML both ways (`activitypub::summary_html` / `summary_text`).
- Accepting a friend elsewhere sends them an `Update{Person}`, on both sides
  (`application::profile::introduce`): each instance read the other's `Person` at request time.
- Whether a viewer may read a card is `CardFacts::card` (domain); the facts come in one query
  (`PgProfileCards`).
- An avatar is replaced upload → `users.avatar_url` → removal of the other types, and cleared
  `users.avatar_url` → removal: the account never points at a removed object.

### Reaching a user
- Whether one account may message another goes through `domain::social::Relation`, read by the
  `Reachability` port in one query — never an ad-hoc check. A block and the contact setting give
  the same refusal, so nobody can tell one from the other
  (`identity-provider/specs/social.md § 2`).

### Conversations
- Every conversation (DM or group) has a stable **`conversation_id UUID`** that never changes regardless of participant count.
- Never derive a conversation key from actor URIs.
- For **DMs**, the UUID is minted at **friendship-accept time** on the accepter's IdP (`SocialGraph::accept` flips both rows and opens the DM in one transaction). It's propagated to the requester's IdP via the WS `friend_accepted` payload (`FriendshipPayload.conversation_id`) for local accepts, or via a non-standard `conversationId` field on the AP `Accept{Follow}` activity for cross-IdP accepts (the peer's `ReceiveAccept` opens its DM under the same id). The first-message-sender path is gone; the WS `dm-conversations` query is invalidated on `friend_accepted` so clients see the row immediately. Group conversations still mint the UUID at creation time.
- **One DM per pair**: the pair is a unique key. An id a client pins or a peer advertises is used only when the pair has no DM yet, and only if it names no conversation or a DM none but the pair ever belonged to (`domain::messaging::may_hold_dm`) — never a group, never another pair's DM.
- **A group's copies converge by stamps**: each instance holding a member keeps its own copy, and
  takes a name, a role, a join or a rejoin from a snapshot only when its stamp is newer than the
  one held (`domain::messaging::GroupSnapshot::changes`) — so a stale snapshot never undoes a
  departure, a rename or a role change (`identity-provider/specs/groups.md § 7`).
- **One Note per member, one copy per instance**: a group activity reaches each member's inbox on
  its own, so an instance holding several members gets it several times, at once or not. What it
  writes once acts for every member there: a stored message is pushed to each
  (`ReceiveMessage`); a roster brings in, checks and announces each account it lists
  (`messaging::shared::Roster`), and only whom `Conversations::mirror_group` says its write
  brought in is told and given a line — never decide "new here" from a read taken before it.
- `kind = 'dm'` | `'group'`. DM titles are derived client-side from `members[0].display_name`. Group titles use the stored `name` column (defaults to comma-joined member display names at creation, editable via `PATCH`).
- **Cross-IdP row-id bridging**: `direct_messages.id` and `message_attachments.id` are NOT freshly generated — they're derived from the trailing UUID of the message's `activity_uri` (`<issuer>/users/<username>/activities/<uuid>`) and the attachment's URL (`<issuer>/api/attachments/<uuid>/content`) respectively. Both IdPs in a cross-server DM see the same activity URLs, so both compute the same row ids. Without this, anything that references a message or attachment by id from inside the encrypted MLS body (reactions' `target_message_id`, `AttachmentBlobKey.id`, edits, replies) silently fails on the receiver. The rule lives in `domain::messaging` (`MessageId::of_activity`, `AttachmentId::of_content_url`) and every writer goes through it; a URI without a trailing UUID gets a fresh id. An inbound attachment URL is kept only when it is the sender's own instance's `/content` endpoint (`AttachmentLimits::admit`), since this IdP later fetches it as itself.

### Redis
- **pub-sub** → ephemeral events (presence states, typing indicators). Loss is acceptable.
- **Streams** → durable events (DMs). Must survive disconnect. Profile and friendship events go
  to the live sessions only.

### Federation
- **Outbound AP delivery** is best-effort, inline `tokio::spawn` per remote inbox — no persistent outbox queue. A delivery never fails the request that caused it: friendship activities go through the fire-and-forget `SocialFederation` port. Each activity owns its own reconciliation story (the next profile change, idempotent retry, a failed 1:1 DM reported to its sender). See `identity-provider/specs/event-delivery.md § 2`.
- **`remote_actors.inbox_url`** is cached from the actor document, at resolution or discovery, only as `specs/06-federation-authentication.md` "Resolving an actor" admits it. Every writer (`remote_actors::upsert()`, `FederatedRemoteActors`) uses `COALESCE(EXCLUDED.inbox_url, remote_actors.inbox_url)` — never overwrite a cached value with `None`.
- **A group's changes travel on their own**: an add, removal, leave, rename or role change made
  here is sent to the group's remote members as `Add`, `Remove`, `Leave` or `Update`, stamped
  (`GroupFederation`, `ReceiveGroupChange`; `identity-provider/specs/groups.md § 8`).
- **A fan-out reaches every remote member, met here or not**: use cases hand the federation actor URIs, and `infrastructure::federation::Inboxes` finds each inbox in the background — the cache, else WebFinger, 10 lookups a send, an unresolved actor left alone for 10 minutes. Never filter recipients on the cache in a use case.
- **HTTP Signatures** are mandatory on all incoming ActivityPub activities and on the inter-IdP endpoints. Reuses the instance's key pair — no separate key material. A signed request with a body goes through `SignedBody` / `SignedJson` / `CallerJson`, which check its `Digest` before the body is read; `SignedPeer` is for bodyless requests only.

### Database
- **Soft deletes**: messages use `deleted_at TIMESTAMPTZ` — never hard-delete.
- **Keyset pagination**: always `(created_at DESC, id DESC)` — never `LIMIT/OFFSET`.

---

## Database schema — quick reference

```
users                    — local accounts (actor_uri, inbox_url, display_name, username (the handle),
                            email lowercase and unique whatever its case,
                                                        avatar_url, pronouns ∈ {he, she, non-binary}, bio, email_verified_at,
                            admitted_at: let in without confirming the address — signs in without a
                            code, is never mailed one, never swept; is_admin: an admin of the
                            instance; invited_by: the admin whose invitation let it in,
                            totp_secret, totp_enabled, totp_last_step — a code is good once,
                            contact_policy: everyone | friends_and_groups (default) | friends)
email_verification_codes — signup codes (peppered HMAC, 10-min expiry, 5 attempts, 5 codes / 10 min)
pending_totp_enrollments — in-flight 2FA secret awaiting first-code verify
pending_totp_logins      — short-lived "passed password, need TOTP" tickets carrying OIDC params
                            (5 attempts)
sessions                 — browser, web app and app sessions (user_id, kind: browser | web | app,
                            client_id for a web app's or an app's, browser_session_id: a web
                            app's, the browser session it hangs under and ends with — one live
                            per browser session and client (a partial unique index), reused by
                            that client's next exchange there; device_id: the E2EE device it
                            signed in — one live session a device, never a browser session's;
                            created_at, last_used_at — never set back; a web app's use stamps
                            its browser session too —, authenticated_at: the password last typed on it, a
                            web app's and an app's copied from their browser session at each
                            exchange, revoked_at, revoked_reason: sign_out | replaced | reuse |
                            device_revoked | signed_out_elsewhere | password_reset): live until
                            revoked or 90 days unused; the cookie names a browser one, every code
                            (authorization_codes.session_id) one, every access token (`sid`) and
                            refresh token a web app's or an app's
refresh_tokens           — chains of refresh tokens, kept as SHA-256 (session_id, client_id,
                            rotated_at, successor_hash): each use rotates the head; a rotated one
                            presented again ends its session
client_sign_ins          — the apps each account signed in to with its password (offline_access
                            once asked, kept): a session signs in silently to these only
recovery_codes           — 10 per user, single-use, peppered HMAC
invitations              — an admin's single-use links (token_hash: SHA-256 only, created_by,
                            created_at, expires_at = 7 days on, used_at + used_by, revoked_at):
                            open while unused, unrevoked, unexpired; swept 30 days after it ended
password_resets          — single-use links setting an account's password (token_hash: SHA-256
                            only, user_id, created_by: the admin who made it, NULL for one the
                            account asked for by mail, created_at, expires_at = 24 hours on for an
                            admin's, 30 minutes for one asked for, used_at, replaced_at): open
                            while unused, not replaced, unexpired; one per account neither used
                            nor replaced (a partial unique index); those asked for counted per
                            account and hour (5 at most), one whose mail failed deleted and the
                            link it replaced given back (replaced_by: the link that replaced
                            it); swept 30 days after it ended
instance_intro           — how the instance introduces itself as an admin saved it (one row, none
                            until the first save; name, description — NULL the default —,
                            updated_by, updated_at): in force over INSTANCE_NAME and
                            INSTANCE_DESCRIPTION
remote_actors            — cache of federated users (inbox_url, display_name, avatar_url, pronouns,
                            bio — as the actor's own `Update{Person}` or document last said, within
                            the profile limits; fetched_at dates the last resolution)
user_settings            — account settings, one client-owned JSONB document per user
                            (sections replaced whole by PATCH /api/settings; ≤ 16 KiB)
friendships              — friend graph (friend_actor_uri, status, direction: outgoing|incoming —
                            only the incoming side may answer; friend_avatar_url, read for a
                            remote friend only — a local one is shown from `users`;
                            accepted_at, set once when the side is accepted, and only then)
user_blocks              — actors a local user blocked (owner_user_id, blocked_actor_uri, created_at;
                            1000 per owner) — never federated
conversations            — anchor for every conversation (kind: dm|group, name, name_at;
                            dm_low/dm_high: a DM's actor pair, unique — one DM per pair)
conversation_members     — participants (actor_uri, joined_at, left_at, role: member|admin,
                            role_at — role is meaningful only for groups; DMs leave both at
                            'member'). joined_at/left_at/role_at and name_at are stamped where
                            the change is made and copied as received; removed_by,
                            departure_view (the group as a removed member last saw it) and
                            dismissed_at, set anew by each departure
direct_messages          — messages (conversation_id, sender_actor_uri, mls_ciphertext, activity_uri,
                            reply_to_id) — body is opaque MLS ciphertext after Phase 3
conversation_reads       — last_read_at per user per conversation (unread tracking)
message_attachments      — file attachments (message_id, storage_key, mime_type, byte_size,
                            original_filename, remote_origin_url)
                            Reactions table was dropped in Phase 3 — reactions are MLS
                            application messages of `kind = "reaction"` inside the encrypted
                            body, computed client-side from the decrypted stream
key_packages             — single-use MLS KeyPackages (per-device stash, expires_at, consumed_at)
user_devices             — per-device metadata (display_name, kind, client: app | browser |
                            unknown — the automatic label: the one its first registration or
                            KeyPackage upload came with, the client's `label` or the User-Agent's,
                            then replaced only from a session that named the device — by each
                            `label`, or the User-Agent's of an unnamed one —; chosen_name: the
                            name its user gave it, NULL until then, shown over display_name, set
                            and cleared by `PUT /api/keys/devices/:device_id/name`; paired_at,
                            last_seen_at, revoked_at), upserted on every `POST /api/keys/packages`;
                            set by `POST /api/keys/devices`: the IdP-attested DRK (drk_public_key,
                            attestation_signature, attestation_kid, attestation_issued_at,
                            attestation_expires_at — whole seconds; the expiry is the text signed)
                            and the HPKE key the DRK signed (hpke_public_key, hpke_key_signature:
                            both or neither, only with a DRK; cleared when the DRK rotates without
                            a new one, and when the device is revoked); history_generation: the
                            history key's generation the device says it holds
device_push_registrations — where a device's push notices go, one per device (device_id, user_id,
                            relay, token — never logged —, updated_at): set and removed by the
                            device's own session, deleted by its revoke
device_approvals         — signatures binding a device to its root key (device_id, drk_public_key,
                            signature, created_at) by another device's root key
                            (approver_device_id) or a generation's approval key (generation) —
                            exactly one; one per approved device and approver; dropped with the
                            approver's revocation, a root-key rotation (the device's and those it
                            signed), and older generations' when a new one is set
approval_requests        — the approval handshake's relay (user_id, device_id asking,
                            approver_device_id: the first other device to post, created_at,
                            expires_at = 10 min on, closed_at — a close, the device's next request,
                            or a party's revoke): one not closed per device, 10 per account an
                            hour, swept an hour after created_at
approval_messages        — a request's opaque messages (request_id, seq 1–12, device_id, body
                            1–4096 bytes, created_at)
history_keys             — the account's history key, one row per account, none until its first
                            device sets one (generation > 0, salt 16 bytes, check_value 32,
                            approval_public_key 32, set_at, set_by_device: the device the
                            setting session named — a session naming none sets no key):
                            replaced only by the next generation, which erases the account's
                            history_messages in the same transaction
history_key_shares       — the history passphrase sealed by a device holding it for a device
                            of the account it approved with the code (user_id, recipient_device_id,
                            generation, sender_device_id, enc 32 bytes, ciphertext 1–1024,
                            signature 64 by the sender's DRK, created_at; opaque): one per
                            recipient and generation, the first stored; deleted by a new
                            generation, the recipient's report, a revoke or DRK rotation of
                            either device, a new HPKE key of the recipient
start_over_requests      — a device not approved asking to set the next generation (id,
                            user_id, device_id asking, generation it would replace, created_at,
                            ended_at, ended_reason: cancelled | withdrawn | used | superseded |
                            revoked | approved): one open an account (a unique index), 3 an
                            account a day; when it matures is computed at each read from the
                            approved devices' sessions, never stored; ended by a cancel, a
                            withdrawal, its device's revoke or approval, or a new generation;
                            swept a week after ended_at
history_messages         — the server-side encrypted plaintext archive (user_id, id,
                            conversation_id, ciphertext, nonce, client_message_id, created_at).
                            Primary key `(user_id, id)` for idempotent upserts. Opaque
                            ciphertexts of the current generation only: clients derive the HAK
                            from the account's passphrase and the generation's salt and
                            encrypt every decrypted plaintext; an upload names its generation
conversation_events      — a group's changes as its conversation shows them (kind, actor_uri,
                            subject_uri, detail, created_at = the change's stamp)
mls_commits              — per-conversation MLS commit log (UNIQUE(conversation_id, epoch))
mls_group_infos          — each conversation's newest MLS GroupInfo, one row (conversation_id,
                            epoch, group_info, updated_at): replaced only by a later epoch's,
                            kept only from a commit stored here
mls_welcomes             — outbound queue for offline device adds (recipient_user_id + device_id)

Created by early migrations and dropped since: `user_identity_keys` (user-level MSK/SSK/USK
trust, replaced by each device's IdP-attested DRK and the approvals between devices) and
`recovery_blobs` (a passphrase-wrapped MSK, replaced by the archive under the HAK and the key
shares).
```

---

## Key design decisions

- **JWT algorithm**: Ed25519 preferred, RS256 for compatibility
- **PKCE**: Mandatory for all clients (S256 only — `plain` is rejected)
- **Password hashing**: Argon2id
- **No client-side password storage on chat servers** — they only validate JWTs via JWKS
- **JWKS**: Must return an array of keys to support key rotation. Chat servers cache JWKS with a TTL and refetch on validation failure — keep the old key in JWKS for at least one full JWT lifetime (default: 1h) before removing it after rotation.
- **ActivityPub actor == OIDC subject**: the same PostgreSQL row backs both identities — no sync overhead.

---

## Security constraints (never violate)

- Never log raw passwords, tokens, or private keys
- JWT `iss` claim must always match `DOMAIN`
- Always validate `redirect_uri` against the client's own document (its `client_id` URL), exactly
- A bearer token is good only while its session lives: every authenticated route and the `/ws`
  upgrade go through `application::auth::Authenticate`, never `TokenVerifier` alone
- A sensitive action — revoking a device, signing out the others, turning TOTP on, clearing the
  history backup, giving a member a password reset link — takes the `RecentlySignedIn`
  extractor: the token's `auth_time` within `RECENT_SIGN_IN` (10 min), else
  `401 insufficient_user_authentication` (RFC 9470) (`identity-provider/specs/auth.md § 1`
  "Sensitive actions"). Replacing the history key asks it past generation 1 only, a rule of the
  domain's (`may_set_history_key`) on the same `Bearer::signed_in_recently`
- What a password alone can't do: name a device on its session or give it another root key
  (both take the device's root key — `domain::auth::may_name_device`,
  `Registration::may_come_from`), relabel a device a session didn't name (its automatic name —
  `BroughtLabel::write`), revoke or rename an approved device (`domain::e2ee::may_revoke`, and
  `may_rename`, which is that rule), turn the second factor on, save to the history backup or
  clear it, sign the other devices out, or commit a device into a conversation's group by itself
  (an external commit, which also takes a session that named its device —
  `may_commit_externally`) once the account has a history key (one rule,
  `may_act_beyond_the_password` — a password reset still ends every session,
  `identity-provider/specs/auth.md § 7` "Changing the password"), or set the next generation from
  a device not approved but through that device's own start over request,
  matured once no approved device has been used for 7 days (`may_replace_history_key`, decided by
  the write under the key's lock) — "approved" is the stored approvals' structure,
  `approval_chain` through `DeviceTrust`, never a copy of it
- A refresh token is never stored, only its SHA-256; nor is an invitation's token or a password
  reset link's, whose paths (`/i/{token}`, `/r/{token}`) the request log writes as `/i/…`, `/r/…`
- Only admins list the members and make password reset links for them (`AuthError::NotAdmin`,
  `403`), only for a member and never for an admin (`domain::auth::reset_target`): an admin
  recovers through `ADMIN_EMAIL` — or, on an open instance, through "Forgot password?" like
  anyone. Making a link takes a recent password — it hands the member's account to whoever holds
  it — and setting the password with any link ends every session of the account and its open
  second-factor tickets in the same transaction
- "Forgot your password?" exists on open instances only (`Registrations::allow_reset_by_mail`)
  and answers the same words, at once, whatever the address: the lookup, the link and the mail
  happen in the background (`api::background::serve_reset_requests`), the address is never in a
  URL nor a log — a relay's refusal is logged by its SMTP code, never its reply. Who gets a link
  and how many is the domain's (`reset_requester`: confirmed or admitted, admins included;
  `may_request_reset`: 5 an hour, counted under the account's lock)
- No reset link signs anyone in, mailed or an admin's: a link forwarded by its owner must not sign
  anyone into the owner's account
- Only admins create, list and revoke invitations: the use cases refuse anyone else
  (`AuthError::NotAdmin`, `403`). Whether someone may sign up uninvited, and whether invitations
  are made, is `domain::auth::Registrations`, asked by the use cases (`Register`,
  `RegisterInvited`, `CreateInvitation`); the pages only show what it says
- The password is typed on this instance's own pages only: never a form on a client. The pages run
  no script but their own file (`/assets/sign-in.js`), their forms take same-origin POSTs only, and an error reaches them as a code —
  never as words a link chooses
- Reject PKCE `plain` challenge method
- HTTP Signature verification is mandatory on all incoming ActivityPub activities
- Private keys must never be stored in the database — use filesystem or secrets manager
- `SESSION_SECRET` is never a key itself: `app::keys::SessionKeys` derives one per purpose from
  all of it (HKDF-SHA256) — the session cookie's, the attachment links'. A new purpose takes a
  new label, never an existing key

## Running and stopping

`Application::build` connects to Postgres, Redis and the object store, runs the migrations, creates
the first admin from `ADMIN_EMAIL` / `ADMIN_PASSWORD` when no account has that address — or
refuses to start, saying why (`identity-provider/specs/auth.md § 4`), as it does for an
invite-only instance with no admin (`identity-provider/specs/auth.md § 6`) — and starts the
background tasks; `run_until_stopped` serves until its stop token is cancelled — by
`SIGTERM` or Ctrl-C in the binary. It then takes no new connection, answers the requests under
way, closes each WebSocket with `1001` and ends the peers' presence streams, lets every background
task finish its run under way — the reset links still waiting are mailed within the same ten
seconds —, and drops what is still open ten seconds on (`identity-provider/specs/presence.md`
§ When the instance stops).

---

## Environment variables

`.env.example` at the repo root documents every variable the service reads, and the root
`README.md` groups them; `app::configuration` is where they are read, every one through `env_var`
(`RUST_LOG` and `LOG_FORMAT` are the observability crate's). A variable unset or empty is read from
the file its `<VAR>_FILE` names, trimmed (Docker secrets): a regular file of at most 64 KiB. Both
set, or a file empty once trimmed, too large or unreadable, refuses the start; no error quotes a
secret, while a non-secret value that doesn't parse is quoted. `DATABASE_PASSWORD` is set on the
connection over any password `DATABASE_URL` holds. `JWT_KEY_ID` unset names the key by its RFC 7638
thumbprint (`jwt_utils::load_ed_keypair`), the same for as long as the key lives. Unset in
production, `SMTP_PORT` is 587, `SMTP_TLS` `tls` on port 465 and `starttls` otherwise; `SMTP_FROM`
is no-reply at `DOMAIN`'s host (`domain::identity::host_of`). `ADMIN_PASSWORD` is only ever read
to create the first admin, never logged and never written over the account's password;
`ADMIN_NAME`, its display name (`Admin` unset, a name people read of 1–50 characters, checked at each start), only to
create it too.
`REGISTRATIONS` is `open` (anyone signs up) or `invite` (only the invited), and unset or empty
means `invite`: an open instance refuses to start without an SMTP relay (`SMTP_HOST` unset or
empty), an invite-only one without an admin (`identity-provider/specs/auth.md § 6`).
`WEB_APP_ORIGIN` overrides the built-in official web app's address
(`domain::auth::OFFICIAL_WEB_APP_ORIGIN`) in any environment; development defaults it to
`http://localhost:5173`. `SOURCE_URL` is where the code the instance runs can be had — NodeInfo's
`software.repository` and the sign-in pages' "Source" link, as AGPL-3.0 § 13 asks of an instance
running modified code —: an http(s) URL (`domain::identity::SourceUrl`), anything else refuses the
start; unset or empty, `domain::identity::PINAI_SOURCE_URL`. `KLIPY_API_KEY` is the Klipy key
NodeInfo hands the instance's clients for their GIF picker (`metadata.gifs`): no secret, though a
key that isn't one (`domain::identity::KlipyKey`) refuses the start without being quoted; unset or
empty, no picker.

---

## Deployment notes

- TLS must be terminated by a reverse proxy (Caddy or Nginx) in production
- In production (`IDP_ENV=production`) every answer carries `Strict-Transport-Security:
  max-age=31536000`, unless its handler set one (`api::http::strict_transport_security`);
  development, plain HTTP on loopback, sends none, which would pin `localhost`
- Both buckets are private: browsers and peers get avatars and attachments through the IdP only
- JWT private keys are mounted as a file secret — never stored in env vars or the database
- Generate keys locally: `openssl genpkey -algorithm ed25519`
- The `keys/` directory is gitignored

---

## Workflow for cross-cutting tasks

The general rule for changes spanning several specs is in the root `CLAUDE.md` and applies
here — it is not repeated, so that it cannot drift. On top of it, a change inside this
service also means:

- Check the quick-reference schema above for any table that needs updating.
- If the workspace structure changed, or API endpoints were added, modified or deleted,
  update the corresponding sections of this file to match.
