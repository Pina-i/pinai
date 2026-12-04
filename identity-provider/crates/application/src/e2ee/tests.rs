use std::sync::{Arc, Mutex};

use domain::DeviceId;
use domain::auth::testing::{
    InMemorySessions, RecordingSessionNotifier, another_web_app, web_client,
};
use domain::auth::{Client, RevokedReason, Sessions};
use domain::e2ee::testing::{
    InMemoryArchive, InMemoryKeyDirectory, InMemoryRemoteKeyPackages, PlainAttester,
    PlainEd25519Verifier, RecordingDeviceNotifier, RecordingDeviceTrustNotifier, hpke_key,
    plain_signature,
};
use domain::e2ee::{
    ATTESTATION_LIFETIME, ApprovalPublicKey, Attest, Attestation, BroughtLabel, ChosenName, Claim,
    ClaimedKeyPackage, Device, DeviceAttester, DeviceLabel, DeviceRootKey, Devices,
    HistoryCheckValue, HistoryGeneration, HistoryKey, HistoryKeys, HistorySalt, Holding,
    HpkeKeyWrite, HpkePublicKey, KeyDirectoryError, KeyPackageBytes, KeyPackagePolicy,
    KeyPackageRefusal, KeyPackages, KeyStoreError, LabelWrite, NewKeyPackage, Renaming, Revocation,
    SignedHpkeKey, UnverifiedHpkeKey, attestation_period,
};
use domain::identity::testing::{InMemoryAccounts, account, remote_actor};
use domain::identity::{Account, ActorUri, Bearer, InstanceOrigin, RemoteActor, Requester};
use domain::social::testing::{BLOCKED, KEPT_OUT_BY_THE_SETTING, StubReachability};
use time::{Duration, OffsetDateTime};

use super::*;

struct World {
    alice: Account,
    bob: Account,
    carol: RemoteActor,
    carols_claim: Claim,
    store: Arc<InMemoryKeyDirectory>,
    sessions: Arc<InMemorySessions>,
    ended: Arc<RecordingSessionNotifier>,
    notifier: Arc<RecordingDeviceNotifier>,
    remote: Arc<InMemoryRemoteKeyPackages>,
    reach: Arc<StubReachability>,
    register: RegisterDevice,
    list: ListDevices,
    revoke: RevokeDevice,
    upload: UploadKeyPackages,
    claim: ClaimKeyPackage,
    status: KeyPackageStatus,
    sweep: SweepKeyPackages,
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap()
}

fn policy() -> KeyPackagePolicy {
    KeyPackagePolicy {
        cap_per_device: 10,
        refill_threshold: 3,
        max_lifetime: Duration::days(30),
    }
}

fn key(byte: u8) -> DeviceRootKey {
    DeviceRootKey::parse(&[byte; 32]).unwrap()
}

/// The HPKE key `[byte; 32]`, as root key `root` signs it for `owner`'s `device`.
fn hpke(owner: &Account, device: DeviceId, root: u8, byte: u8) -> UnverifiedHpkeKey {
    let hpke_key = HpkePublicKey::parse(&[byte; 32]).unwrap();
    let signature = plain_signature(
        &key(root),
        &hpke_key.canonical_bytes(&owner.actor_uri, device),
    );
    UnverifiedHpkeKey::new(hpke_key, signature)
}

fn package(byte: u8) -> NewKeyPackage {
    NewKeyPackage {
        bytes: KeyPackageBytes::parse(vec![byte; 4]).unwrap(),
        expires_at: now() + Duration::days(7),
    }
}

fn batch(n: u8) -> Vec<NewKeyPackage> {
    (1..=n).map(package).collect()
}

fn phone() -> DeviceLabel {
    DeviceLabel::from_client("Chrome on Android", "phone", "browser").unwrap()
}

/// A label read from a `User-Agent`.
fn guessed(label: DeviceLabel) -> BroughtLabel {
    BroughtLabel::FromUserAgent(label)
}

/// What a request without a `User-Agent` brings.
fn unlabelled() -> BroughtLabel {
    guessed(DeviceLabel::unknown())
}

fn world() -> World {
    let (alice, bob) = (account("alice"), account("bob"));
    let carol = remote_actor("carol_k2m9x@idp.carol.test");
    let carols_claim = Claim {
        package: ClaimedKeyPackage {
            device: DeviceId::generate(),
            bytes: KeyPackageBytes::parse(vec![42; 8]).unwrap(),
            expires_at: now() + Duration::days(3),
        },
        remaining: 20,
        needs_refill: false,
    };
    let accounts = Arc::new(InMemoryAccounts::with([alice.clone(), bob.clone()]));
    accounts.signing_up(account("kai"));
    let store = Arc::new(InMemoryKeyDirectory::default());
    let sessions = Arc::new(InMemorySessions::default());
    let ended = Arc::new(RecordingSessionNotifier::default());
    let notifier = Arc::new(RecordingDeviceNotifier::default());
    let reach = Arc::new(StubReachability::default());
    let remote = Arc::new(InMemoryRemoteKeyPackages::with(
        carol.actor_uri.clone(),
        carols_claim.clone(),
    ));
    World {
        register: RegisterDevice::new(
            accounts.clone(),
            store.clone(),
            Arc::new(PlainAttester),
            Arc::new(PlainEd25519Verifier),
            sessions.clone(),
            notifier.clone(),
        ),
        list: ListDevices::new(store.clone(), store.clone(), sessions.clone()),
        revoke: RevokeDevice::new(
            store.clone(),
            sessions.clone(),
            store.clone(),
            ended.clone(),
            Arc::new(RecordingDeviceTrustNotifier::default()),
        ),
        upload: UploadKeyPackages::new(policy(), sessions.clone(), store.clone(), store.clone()),
        claim: ClaimKeyPackage::new(
            InstanceOrigin::parse("http://localhost:8080").unwrap(),
            policy(),
            accounts,
            store.clone(),
            remote.clone(),
            reach.clone(),
            notifier.clone(),
        ),
        status: KeyPackageStatus::new(policy(), store.clone()),
        sweep: SweepKeyPackages::new(store.clone()),
        alice,
        bob,
        carol,
        carols_claim,
        store,
        sessions,
        ended,
        notifier,
        remote,
        reach,
    }
}

impl World {
    /// A session of `who`'s, naming `device` when given.
    async fn signed_in(&self, who: &Account, device: Option<DeviceId>) -> Bearer {
        let session = self.sessions.live_at(who.id, now());
        if let Some(device) = device {
            self.sessions
                .link(who.id, session, device, now())
                .await
                .unwrap();
        }
        Bearer {
            user: who.id,
            session,
            authenticated_at: now(),
        }
    }

    /// `who` registers `device` under root key `root`, from a session that names no device yet.
    async fn register_as(
        &self,
        who: &Account,
        device: DeviceId,
        root: u8,
        brought: Option<UnverifiedHpkeKey>,
        at: OffsetDateTime,
    ) -> Result<Registered, KeyDirectoryError> {
        let bearer = self.signed_in(who, None).await;
        self.register
            .execute(&bearer, device, key(root), brought, &unlabelled(), at)
            .await
    }

    /// The same from a session that named `device`: what a rotation takes.
    async fn rotate_as(
        &self,
        who: &Account,
        device: DeviceId,
        root: u8,
        brought: Option<UnverifiedHpkeKey>,
        at: OffsetDateTime,
    ) -> Result<Registered, KeyDirectoryError> {
        let bearer = self.signed_in(who, Some(device)).await;
        self.register
            .execute(&bearer, device, key(root), brought, &unlabelled(), at)
            .await
    }

    /// The HPKE key `device` holds, as bytes.
    async fn held_key(&self, device: DeviceId) -> Option<Vec<u8>> {
        let device = self.store.find(device).await.unwrap().expect("recorded");
        device.hpke_key.map(|held| held.key.as_bytes().to_vec())
    }

    /// The same use case over `devices`.
    fn registering_over(&self, devices: Arc<dyn Devices>) -> RegisterDevice {
        RegisterDevice::new(
            Arc::new(InMemoryAccounts::with([self.alice.clone()])),
            devices,
            Arc::new(PlainAttester),
            Arc::new(PlainEd25519Verifier),
            self.sessions.clone(),
            self.notifier.clone(),
        )
    }

    async fn upload(&self, owner: &Account, device: DeviceId, packages: Vec<NewKeyPackage>) {
        self.upload
            .execute(
                &self.signed_in(owner, None).await,
                device,
                guessed(phone()),
                packages,
                now(),
            )
            .await
            .unwrap();
    }

    async fn claim_as(
        &self,
        requester: Requester,
        target: &ActorUri,
        device: Option<DeviceId>,
    ) -> Result<Claim, KeyDirectoryError> {
        self.claim.execute(&requester, target, device).await
    }
}

#[tokio::test]
async fn a_first_registration_attests_the_key_and_tells_the_owners_other_devices() {
    let w = world();
    let (device, at) = (DeviceId::generate(), now());

    let registered = w.register_as(&w.alice, device, 1, None, at).await.unwrap();

    let expires_at = at + ATTESTATION_LIFETIME;
    assert_eq!(
        registered.signed,
        PlainAttester.attest(
            &w.alice.actor_uri,
            device,
            &key(1),
            attestation_period(at).1
        )
    );
    assert_eq!(
        (registered.issued_at, registered.expires_at),
        (at, expires_at)
    );
    let stored = w.store.find(device).await.unwrap().expect("recorded");
    let attestation = stored.attestation.expect("attested");
    assert_eq!(
        (stored.owner, stored.label, attestation.root_key),
        (w.alice.id, DeviceLabel::unknown(), key(1))
    );
    assert_eq!(
        (
            attestation.signature,
            attestation.kid,
            attestation.expires_at
        ),
        (
            registered.signed.signature,
            registered.signed.kid,
            expires_at
        )
    );
    assert_eq!(
        w.notifier.joined(),
        vec![(w.alice.id, w.alice.actor_uri.clone(), device)]
    );
}

#[tokio::test]
async fn registering_again_renews_or_rotates_the_key_without_telling_anyone() {
    let w = world();
    let (device, later) = (DeviceId::generate(), now() + Duration::days(300));
    w.register_as(&w.alice, device, 1, None, now())
        .await
        .unwrap();

    w.register_as(&w.alice, device, 1, None, later)
        .await
        .unwrap();
    let renewed = w.store.find(device).await.unwrap().unwrap();
    w.rotate_as(&w.alice, device, 2, None, now()).await.unwrap();
    let rotated = w.store.find(device).await.unwrap().unwrap();

    assert_eq!(
        renewed.attestation.unwrap().expires_at,
        later + ATTESTATION_LIFETIME
    );
    assert_eq!(rotated.attestation.unwrap().root_key, key(2));
    assert_eq!(w.notifier.joined().len(), 1, "only the first registration");
}

#[tokio::test]
async fn another_root_key_from_a_session_that_named_no_device_is_refused_and_changes_nothing() {
    let w = world();
    let device = DeviceId::generate();
    w.register_as(
        &w.alice,
        device,
        1,
        Some(hpke(&w.alice, device, 1, 9)),
        now(),
    )
    .await
    .unwrap();
    let before = w.store.find(device).await.unwrap().unwrap();

    let refused = w.register_as(&w.alice, device, 2, None, now()).await;

    assert!(
        matches!(refused, Err(KeyDirectoryError::DeviceRequired(_))),
        "{:?}",
        refused.err()
    );
    assert_eq!(w.store.find(device).await.unwrap().unwrap(), before);
}

#[tokio::test]
async fn an_attestation_is_issued_in_whole_seconds_and_signed_so() {
    let w = world();
    let (device, second) = (DeviceId::generate(), now());

    let registered = w
        .register_as(
            &w.alice,
            device,
            1,
            None,
            second + Duration::nanoseconds(123_456_789),
        )
        .await
        .unwrap();

    assert_eq!(
        (registered.issued_at, registered.expires_at),
        (second, second + ATTESTATION_LIFETIME)
    );
    assert_eq!(
        registered.signed,
        PlainAttester.attest(
            &w.alice.actor_uri,
            device,
            &key(1),
            attestation_period(second).1
        )
    );
}

#[tokio::test]
async fn a_registration_stores_the_hpke_key_its_root_key_signed() {
    let w = world();
    let device = DeviceId::generate();

    w.register_as(
        &w.alice,
        device,
        1,
        Some(hpke(&w.alice, device, 1, 9)),
        now(),
    )
    .await
    .unwrap();

    let stored = w.store.find(device).await.unwrap().expect("recorded");
    assert_eq!(stored.attestation.unwrap().root_key, key(1));
    assert_eq!(w.held_key(device).await, Some(vec![9; 32]));
}

#[tokio::test]
async fn an_hpke_key_its_root_key_did_not_sign_is_refused_and_changes_nothing() {
    let w = world();
    let (device, new) = (DeviceId::generate(), DeviceId::generate());
    w.register_as(
        &w.alice,
        device,
        1,
        Some(hpke(&w.alice, device, 1, 9)),
        now(),
    )
    .await
    .unwrap();
    let before = w.store.find(device).await.unwrap();

    let renewal = w
        .register_as(
            &w.alice,
            device,
            1,
            Some(hpke(&w.alice, device, 2, 8)),
            now() + Duration::days(1),
        )
        .await;
    let first_time = w
        .register_as(&w.alice, new, 1, Some(hpke(&w.alice, new, 2, 9)), now())
        .await;

    for refused in [renewal, first_time] {
        assert!(
            matches!(refused, Err(KeyDirectoryError::HpkeKeyUnsigned)),
            "{:?}",
            refused.err()
        );
    }
    assert_eq!(w.store.find(device).await.unwrap(), before);
    assert_eq!(w.store.find(new).await.unwrap(), None);
    assert_eq!(w.notifier.joined().len(), 1, "the first device only");
}

#[tokio::test]
async fn a_renewal_keeps_the_hpke_key_and_a_rotation_drops_it_unless_it_brings_one() {
    let w = world();
    let (kept, dropped) = (DeviceId::generate(), DeviceId::generate());
    for device in [kept, dropped] {
        w.register_as(
            &w.alice,
            device,
            1,
            Some(hpke(&w.alice, device, 1, 9)),
            now(),
        )
        .await
        .unwrap();
    }

    w.register_as(&w.alice, kept, 1, None, now()).await.unwrap();
    let renewed = w.held_key(kept).await;
    w.rotate_as(&w.alice, kept, 2, Some(hpke(&w.alice, kept, 2, 7)), now())
        .await
        .unwrap();
    let rotated_with_one = w.held_key(kept).await;
    w.rotate_as(&w.alice, dropped, 2, None, now())
        .await
        .unwrap();
    let rotated_without = w.held_key(dropped).await;

    assert_eq!(renewed, Some(vec![9; 32]));
    assert_eq!(rotated_with_one, Some(vec![7; 32]));
    assert_eq!(rotated_without, None, "only the old root key signed it");
}

#[tokio::test]
async fn a_new_hpke_key_replaces_the_one_held() {
    let w = world();
    let device = DeviceId::generate();
    for byte in [9, 8] {
        w.register_as(
            &w.alice,
            device,
            1,
            Some(hpke(&w.alice, device, 1, byte)),
            now(),
        )
        .await
        .unwrap();
    }

    assert_eq!(w.held_key(device).await, Some(vec![8; 32]));
}

#[tokio::test]
async fn a_device_its_key_packages_recorded_registers_its_hpke_key_for_the_first_time() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(1)).await;

    w.register_as(
        &w.alice,
        device,
        1,
        Some(hpke(&w.alice, device, 1, 9)),
        now(),
    )
    .await
    .unwrap();

    assert_eq!(w.held_key(device).await, Some(vec![9; 32]));
    assert_eq!(
        w.notifier.joined(),
        vec![(w.alice.id, w.alice.actor_uri.clone(), device)]
    );
}

#[tokio::test]
async fn a_session_registers_only_the_device_it_declared() {
    let w = world();
    let (laptop, phone, new) = (
        DeviceId::generate(),
        DeviceId::generate(),
        DeviceId::generate(),
    );
    for device in [laptop, phone] {
        w.register_as(&w.alice, device, 1, None, now())
            .await
            .unwrap();
    }
    let phones = w.store.find(phone).await.unwrap();
    let on_the_laptop = w.signed_in(&w.alice, Some(laptop)).await;

    let the_phone = w
        .register
        .execute(
            &on_the_laptop,
            phone,
            key(2),
            Some(hpke(&w.alice, phone, 2, 9)),
            &unlabelled(),
            now(),
        )
        .await;
    let itself = w
        .register
        .execute(&on_the_laptop, laptop, key(1), None, &unlabelled(), now())
        .await;
    let a_new_one = w
        .register
        .execute(&on_the_laptop, new, key(3), None, &unlabelled(), now())
        .await;

    for refused in [the_phone, a_new_one] {
        assert!(
            matches!(refused, Err(KeyDirectoryError::NotTheSessionsDevice)),
            "{:?}",
            refused.err()
        );
    }
    assert_eq!(w.store.find(phone).await.unwrap(), phones);
    assert_eq!(w.store.find(new).await.unwrap(), None);
    assert!(itself.is_ok(), "{:?}", itself.err());
}

/// Lets another write land between a registration's read of the device and its write.
struct Racing {
    store: Arc<InMemoryKeyDirectory>,
    meanwhile: Mutex<Option<Meanwhile>>,
}

enum Meanwhile {
    Revoke,
    /// Under the root key it holds.
    RegisterKey(SignedHpkeKey),
    /// Before every write.
    Always,
}

impl Racing {
    fn new(store: Arc<InMemoryKeyDirectory>, meanwhile: Meanwhile) -> Arc<Self> {
        Arc::new(Self {
            store,
            meanwhile: Mutex::new(Some(meanwhile)),
        })
    }
}

#[async_trait::async_trait]
impl Devices for Racing {
    async fn find(&self, id: DeviceId) -> Result<Option<Device>, KeyStoreError> {
        self.store.find(id).await
    }

    async fn list(&self, owner: domain::UserId) -> Result<Vec<Device>, KeyStoreError> {
        self.store.list(owner).await
    }

    async fn attest(
        &self,
        owner: domain::UserId,
        id: DeviceId,
        label: &LabelWrite,
        read: Option<&Device>,
        attestation: &Attestation,
        hpke_key: &HpkeKeyWrite,
    ) -> Result<Attest, KeyStoreError> {
        let meanwhile = {
            let mut meanwhile = self.meanwhile.lock().unwrap();
            if matches!(*meanwhile, Some(Meanwhile::Always)) {
                return Ok(Attest::Stale);
            }
            meanwhile.take()
        };
        match meanwhile {
            Some(Meanwhile::Revoke) => {
                self.store
                    .revoke(owner, id, Some(id), time::OffsetDateTime::now_utc())
                    .await?;
            }
            Some(Meanwhile::RegisterKey(key)) => {
                let current = self.store.find(id).await?;
                let held = current.as_ref().and_then(|d| d.attestation.clone());
                self.store
                    .attest(
                        owner,
                        id,
                        label,
                        current.as_ref(),
                        &held.expect("attested"),
                        &HpkeKeyWrite::Set(key),
                    )
                    .await?;
            }
            _ => {}
        }
        self.store
            .attest(owner, id, label, read, attestation, hpke_key)
            .await
    }

    async fn revoke(
        &self,
        owner: domain::UserId,
        id: DeviceId,
        by: Option<DeviceId>,
        now: time::OffsetDateTime,
    ) -> Result<Revocation, KeyStoreError> {
        self.store.revoke(owner, id, by, now).await
    }

    async fn rename(
        &self,
        owner: domain::UserId,
        id: DeviceId,
        by: Option<DeviceId>,
        name: Option<&ChosenName>,
    ) -> Result<Renaming, KeyStoreError> {
        self.store.rename(owner, id, by, name).await
    }

    async fn hold_history_key(
        &self,
        owner: domain::UserId,
        id: DeviceId,
        generation: HistoryGeneration,
    ) -> Result<Holding, KeyStoreError> {
        let meanwhile = self.meanwhile.lock().unwrap().take();
        if let Some(Meanwhile::Revoke) = meanwhile {
            self.store
                .revoke(owner, id, Some(id), time::OffsetDateTime::now_utc())
                .await?;
        }
        self.store.hold_history_key(owner, id, generation).await
    }
}

#[tokio::test]
async fn a_device_revoked_while_it_reports_its_history_key_is_refused() {
    let w = world();
    let keys = Arc::new(InMemoryArchive::default());
    let store = Arc::new(InMemoryKeyDirectory::keyed_by(keys.clone()));
    let device = DeviceId::generate();
    let unnamed = w.signed_in(&w.alice, None).await;
    w.registering_over(store.clone())
        .execute(&unnamed, device, key(1), None, &unlabelled(), now())
        .await
        .unwrap();
    let bearer = w.signed_in(&w.alice, Some(device)).await;
    keys.replace(
        w.alice.id,
        &first_history_key(),
        device,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let report = ReportHistoryKey::new(
        w.sessions.clone(),
        Racing::new(store.clone(), Meanwhile::Revoke),
        keys,
    );

    let refused = report
        .execute(&bearer, device, HistoryGeneration::FIRST)
        .await;

    assert!(
        matches!(refused, Err(KeyDirectoryError::DeviceRevoked)),
        "{refused:?}"
    );
    let device = store.find(device).await.unwrap().unwrap();
    assert_eq!(device.history_generation, None);
}

fn first_history_key() -> HistoryKey {
    HistoryKey {
        generation: HistoryGeneration::FIRST,
        salt: HistorySalt::parse(&[1; 16]).unwrap(),
        check_value: HistoryCheckValue::parse(&[2; 32]).unwrap(),
        approval_public_key: ApprovalPublicKey::parse(&[3; 32]).unwrap(),
    }
}

#[tokio::test]
async fn a_registration_that_loses_a_race_decides_again_on_what_won() {
    let w = world();
    let device = DeviceId::generate();
    w.register_as(&w.alice, device, 1, None, now())
        .await
        .unwrap();
    let racing = Racing::new(w.store.clone(), Meanwhile::RegisterKey(hpke_key(9)));
    let bearer = w.signed_in(&w.alice, None).await;

    w.registering_over(racing)
        .execute(&bearer, device, key(1), None, &unlabelled(), now())
        .await
        .unwrap();

    assert_eq!(
        w.held_key(device).await,
        Some(vec![9; 32]),
        "the renewal keeps the key registered meanwhile"
    );
}

#[tokio::test]
async fn a_device_revoked_while_it_registers_gets_nothing_written() {
    let w = world();
    let device = DeviceId::generate();
    w.register_as(&w.alice, device, 1, None, now())
        .await
        .unwrap();
    let before = w.store.find(device).await.unwrap().unwrap();
    let bearer = w.signed_in(&w.alice, None).await;

    let refused = w
        .registering_over(Racing::new(w.store.clone(), Meanwhile::Revoke))
        .execute(
            &bearer,
            device,
            key(1),
            Some(hpke(&w.alice, device, 1, 9)),
            &unlabelled(),
            now() + Duration::days(1),
        )
        .await;

    assert!(
        matches!(refused, Err(KeyDirectoryError::DeviceRevoked)),
        "{:?}",
        refused.err()
    );
    let after = w.store.find(device).await.unwrap().unwrap();
    assert!(after.is_revoked());
    assert_eq!(
        (after.attestation, after.hpke_key),
        (before.attestation, None)
    );
}

#[tokio::test]
async fn a_device_that_keeps_changing_fails_its_registration() {
    let w = world();
    let bearer = w.signed_in(&w.alice, None).await;

    let failed = w
        .registering_over(Racing::new(w.store.clone(), Meanwhile::Always))
        .execute(
            &bearer,
            DeviceId::generate(),
            key(1),
            None,
            &unlabelled(),
            now(),
        )
        .await;

    assert!(
        matches!(failed, Err(KeyDirectoryError::Unexpected(_))),
        "{:?}",
        failed.err()
    );
}

#[tokio::test]
async fn the_owner_lists_its_own_devices() {
    let w = world();
    let (laptop, phone) = (DeviceId::generate(), DeviceId::generate());
    w.register_as(&w.alice, laptop, 1, None, now())
        .await
        .unwrap();
    w.upload(&w.alice, phone, batch(1)).await;
    w.upload(&w.bob, DeviceId::generate(), batch(1)).await;
    let used = now() - Duration::hours(2);
    let session = w.sessions.live_at(w.alice.id, used);
    w.sessions
        .link(w.alice.id, session, laptop, now())
        .await
        .unwrap();

    let listed: Vec<(DeviceId, Option<OffsetDateTime>)> = w
        .list
        .execute(w.alice.id, now())
        .await
        .unwrap()
        .iter()
        .map(|d| (d.device.id, d.last_active_at))
        .collect();

    assert_eq!(
        listed,
        vec![(phone, None), (laptop, Some(used))],
        "the laptop is signed in, the phone isn't"
    );
}

#[tokio::test]
async fn revoking_a_device_signs_it_out() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(1)).await;
    let session = w.sessions.live_at(w.alice.id, now());
    w.sessions
        .link(w.alice.id, session, device, now())
        .await
        .unwrap();

    let by_bob = w
        .revoke
        .execute(&w.signed_in(&w.bob, None).await, device, now())
        .await;
    let still = w
        .sessions
        .find(session)
        .await
        .unwrap()
        .unwrap()
        .is_live(now());
    w.revoke
        .execute(&w.signed_in(&w.alice, None).await, device, now())
        .await
        .unwrap();

    assert!(matches!(by_bob, Err(KeyDirectoryError::DeviceNotFound)));
    assert!(still, "another account's revoke ends nothing");
    assert_eq!(
        w.sessions.reason(session),
        Some(RevokedReason::DeviceRevoked)
    );
    let browser = w.sessions.find(session).await.unwrap().unwrap().browser();
    assert_eq!(
        w.ended.ended(),
        [browser.unwrap(), session],
        "its sockets close, its browser's with them"
    );
}

#[tokio::test]
async fn revoking_a_device_again_ends_what_a_revoke_cut_short_left_signed_in() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(1)).await;
    w.store
        .revoke(
            w.alice.id,
            device,
            Some(device),
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
    let session = w.signed_in(&w.alice, None).await.session;
    w.sessions
        .link(w.alice.id, session, device, now())
        .await
        .unwrap();

    w.revoke
        .execute(&w.signed_in(&w.alice, None).await, device, now())
        .await
        .unwrap();

    assert_eq!(
        w.sessions.reason(session),
        Some(RevokedReason::DeviceRevoked),
        "the flag was set, the sessions not yet"
    );
}

#[tokio::test]
async fn revoking_a_web_apps_device_signs_out_the_browser_it_signed_in_through() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(1)).await;
    let browser = w.sessions.open_browser(w.alice.id, now()).await.unwrap();
    let under = async |client: Client| {
        w.sessions
            .open_under(browser, &client.id, now())
            .await
            .unwrap()
            .unwrap()
            .id
    };
    let on_device = under(web_client()).await;
    let beside = under(another_web_app()).await;
    w.sessions
        .link(w.alice.id, on_device, device, now())
        .await
        .unwrap();
    let elsewhere = w.signed_in(&w.alice, None).await.session;

    w.revoke
        .execute(&w.signed_in(&w.alice, None).await, device, now())
        .await
        .unwrap();

    for ended in [on_device, browser, beside] {
        assert_eq!(
            w.sessions.reason(ended),
            Some(RevokedReason::DeviceRevoked),
            "{ended}: its cookie would sign the device in again"
        );
    }
    let mut told = w.ended.ended();
    told.sort();
    let mut expected = vec![on_device, browser, beside];
    expected.sort();
    assert_eq!(told, expected, "their sockets close");
    assert_eq!(w.sessions.reason(elsewhere), None);
}

#[tokio::test]
async fn a_device_is_revoked_by_its_owner_and_not_found_by_anyone_else() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(1)).await;

    let by_bob = w
        .revoke
        .execute(&w.signed_in(&w.bob, None).await, device, now())
        .await;
    let unknown = w
        .revoke
        .execute(
            &w.signed_in(&w.alice, None).await,
            DeviceId::generate(),
            now(),
        )
        .await;
    w.revoke
        .execute(&w.signed_in(&w.alice, None).await, device, now())
        .await
        .unwrap();
    let again = w
        .revoke
        .execute(&w.signed_in(&w.alice, None).await, device, now())
        .await;

    assert!(
        matches!(by_bob, Err(KeyDirectoryError::DeviceNotFound)),
        "{by_bob:?}"
    );
    assert!(
        matches!(unknown, Err(KeyDirectoryError::DeviceNotFound)),
        "{unknown:?}"
    );
    assert!(again.is_ok(), "{again:?}");
    assert!(
        w.store
            .find(device)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
}

#[tokio::test]
async fn an_upload_stashes_the_batch_and_names_a_new_device() {
    let w = world();
    let device = DeviceId::generate();

    let uploaded = w
        .upload
        .execute(
            &w.signed_in(&w.alice, None).await,
            device,
            guessed(phone()),
            batch(2),
            now(),
        )
        .await
        .unwrap();
    let again = w
        .upload
        .execute(
            &w.signed_in(&w.alice, None).await,
            device,
            unlabelled(),
            batch(3),
            now(),
        )
        .await
        .unwrap();

    assert_eq!(
        (uploaded, again),
        (
            Uploaded {
                uploaded: 2,
                available_after: 2
            },
            Uploaded {
                uploaded: 3,
                available_after: 5
            }
        )
    );
    let stored = w.store.find(device).await.unwrap().unwrap();
    assert_eq!((stored.owner, stored.label), (w.alice.id, phone()));
}

#[tokio::test]
async fn an_upload_past_the_cap_is_refused_whole() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(9)).await;

    let full = w
        .upload
        .execute(
            &w.signed_in(&w.alice, None).await,
            device,
            guessed(phone()),
            batch(2),
            now(),
        )
        .await;

    assert!(
        matches!(
            full,
            Err(KeyDirectoryError::Refused(KeyPackageRefusal::StashFull {
                available: 9,
                uploading: 2,
                cap: 10
            }))
        ),
        "{full:?}"
    );
    assert_eq!(w.store.available(w.alice.id, device).await.unwrap(), 9);
    assert_eq!(
        w.store
            .available_per_device(w.alice.id)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// The device's clock is not ours: an expiry it got wrong is stored within the lifetime, not refused.
#[tokio::test]
async fn an_upload_whose_expiries_are_off_is_stored_within_the_lifetime() {
    let w = world();
    let (ahead, behind) = (DeviceId::generate(), DeviceId::generate());
    let at = now();
    let mut too_long = batch(1);
    too_long[0].expires_at = at + Duration::days(30) + Duration::seconds(5);
    let mut gone = batch(1);
    gone[0].expires_at = at - Duration::days(1);

    for (device, packages) in [(ahead, too_long), (behind, gone)] {
        let uploaded = w
            .upload
            .execute(
                &w.signed_in(&w.alice, None).await,
                device,
                guessed(phone()),
                packages,
                at,
            )
            .await;
        assert!(
            matches!(
                uploaded,
                Ok(Uploaded {
                    uploaded: 1,
                    available_after: 1
                })
            ),
            "{uploaded:?}"
        );
    }
    for device in [ahead, behind] {
        let claim = w
            .claim_as(
                Requester::User(w.alice.id),
                &w.alice.actor_uri,
                Some(device),
            )
            .await
            .unwrap();
        assert_eq!(claim.package.expires_at, at + Duration::days(30));
    }
}

#[tokio::test]
async fn a_claim_for_a_local_account_hands_out_its_oldest_package_and_says_when_to_refill() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, vec![package(1)]).await;
    w.upload(&w.alice, device, batch(3)).await;

    let claim = w
        .claim_as(Requester::User(w.bob.id), &w.alice.actor_uri, None)
        .await
        .unwrap();

    assert_eq!(
        (
            claim.package.device,
            claim.package.bytes,
            claim.remaining,
            claim.needs_refill
        ),
        (device, package(1).bytes, 3, true)
    );
    assert!(w.remote.asked().is_empty());
}

#[tokio::test]
async fn a_claim_for_a_pinned_device_takes_from_that_device_only() {
    let w = world();
    let (laptop, phone) = (DeviceId::generate(), DeviceId::generate());
    w.upload(&w.alice, laptop, batch(5)).await;
    w.upload(&w.alice, phone, vec![package(9)]).await;

    let claim = w
        .claim_as(Requester::User(w.alice.id), &w.alice.actor_uri, Some(phone))
        .await
        .unwrap();
    let emptied = w
        .claim_as(Requester::User(w.alice.id), &w.alice.actor_uri, Some(phone))
        .await;

    assert_eq!(
        (claim.package.device, claim.package.bytes, claim.remaining),
        (phone, package(9).bytes, 0)
    );
    assert!(
        matches!(emptied, Err(KeyDirectoryError::NoKeyPackage)),
        "{emptied:?}"
    );
}

#[tokio::test]
async fn a_claim_names_no_user_or_no_package_when_there_is_none() {
    let w = world();
    let nobody = ActorUri::parse("http://localhost:8080/users/nobody_t3st0").unwrap();

    let unknown = w.claim_as(Requester::User(w.alice.id), &nobody, None).await;
    let empty = w
        .claim_as(Requester::User(w.alice.id), &w.bob.actor_uri, None)
        .await;

    assert!(
        matches!(unknown, Err(KeyDirectoryError::UserNotFound)),
        "{unknown:?}"
    );
    assert!(
        matches!(empty, Err(KeyDirectoryError::NoKeyPackage)),
        "{empty:?}"
    );
}

#[tokio::test]
async fn a_claim_for_a_sign_up_still_to_confirm_names_no_user() {
    let w = world();
    let kai = account("kai").actor_uri;
    let carols = Requester::Peer(w.carol.actor_uri.clone());

    for requester in [Requester::User(w.alice.id), carols] {
        let one = w.claim.execute(&requester, &kai, None).await;
        let each = w.claim.each_device(&requester, &kai).await;

        assert!(
            matches!(one, Err(KeyDirectoryError::UserNotFound)),
            "{one:?}"
        );
        assert!(
            matches!(each, Err(KeyDirectoryError::UserNotFound)),
            "{each:?}"
        );
    }
}

#[tokio::test]
async fn a_users_claim_for_an_account_elsewhere_is_asked_of_its_instance() {
    let w = world();
    let phone = DeviceId::generate();

    let claim = w
        .claim_as(Requester::User(w.alice.id), &w.carol.actor_uri, Some(phone))
        .await
        .unwrap();

    assert_eq!(claim, w.carols_claim);
    assert_eq!(
        w.remote.asked(),
        vec![(
            w.alice.actor_uri.clone(),
            w.carol.actor_uri.clone(),
            Some(phone)
        )]
    );
}

#[tokio::test]
async fn a_peer_claims_only_for_accounts_of_this_instance() {
    let w = world();
    let peer = ActorUri::parse("https://idp.carol.test/actor").unwrap();
    w.upload(&w.alice, DeviceId::generate(), batch(1)).await;

    let local = w
        .claim_as(Requester::Peer(peer.clone()), &w.alice.actor_uri, None)
        .await;
    let relayed = w
        .claim_as(Requester::Peer(peer), &w.carol.actor_uri, None)
        .await;

    assert!(local.is_ok(), "{local:?}");
    assert!(
        matches!(relayed, Err(KeyDirectoryError::PeerMustTargetLocal)),
        "{relayed:?}"
    );
    assert!(w.remote.asked().is_empty());
}

#[tokio::test]
async fn the_stash_status_counts_each_device_against_the_threshold() {
    let w = world();
    let (laptop, phone) = (DeviceId::generate(), DeviceId::generate());
    w.upload(&w.alice, laptop, batch(5)).await;
    w.upload(&w.alice, phone, batch(2)).await;

    let mut status = w.status.execute(w.alice.id).await.unwrap();
    status.devices.sort_by_key(|d| d.available);

    assert_eq!(
        status,
        StashStatus {
            devices: vec![
                DeviceStash {
                    device: phone,
                    available: 2,
                    needs_refill: true
                },
                DeviceStash {
                    device: laptop,
                    available: 5,
                    needs_refill: false
                },
            ],
            refill_threshold: 3,
            cap: 10,
        }
    );
}

#[tokio::test]
async fn spent_packages_are_swept_once_their_grace_is_over() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(3)).await;
    w.claim_as(Requester::User(w.bob.id), &w.alice.actor_uri, None)
        .await
        .unwrap();

    let within_grace = w.sweep.execute(now()).await.unwrap();
    let after_grace = w.sweep.execute(now() + Duration::days(2)).await.unwrap();

    assert_eq!((within_grace, after_grace), (0, 1));
    assert_eq!(w.store.available(w.alice.id, device).await.unwrap(), 2);
}

#[tokio::test]
async fn a_revoked_device_neither_renews_its_attestation_nor_publishes_key_packages() {
    let w = world();
    let device = DeviceId::generate();
    w.register_as(&w.alice, device, 1, None, now())
        .await
        .unwrap();
    w.revoke
        .execute(&w.signed_in(&w.alice, None).await, device, now())
        .await
        .unwrap();
    let revoked = w.store.find(device).await.unwrap();

    let renewal = w.register_as(&w.alice, device, 1, None, now()).await;
    let with_a_key = w
        .register_as(
            &w.alice,
            device,
            1,
            Some(hpke(&w.alice, device, 1, 9)),
            now(),
        )
        .await;
    let upload = w
        .upload
        .execute(
            &w.signed_in(&w.alice, None).await,
            device,
            guessed(phone()),
            batch(1),
            now(),
        )
        .await;

    for refused in [renewal, with_a_key] {
        assert!(
            matches!(refused, Err(KeyDirectoryError::DeviceRevoked)),
            "{:?}",
            refused.err()
        );
    }
    assert_eq!(w.store.find(device).await.unwrap(), revoked);
    assert!(
        matches!(upload, Err(KeyDirectoryError::DeviceRevoked)),
        "{upload:?}"
    );
    assert_eq!(w.store.available(w.alice.id, device).await.unwrap(), 0);
}

#[tokio::test]
async fn a_device_id_another_account_holds_is_neither_registered_nor_stocked() {
    let w = world();
    let device = DeviceId::generate();
    w.register_as(&w.alice, device, 1, None, now())
        .await
        .unwrap();
    let alices = w.store.find(device).await.unwrap();

    let registered = w.register_as(&w.bob, device, 2, None, now()).await;
    let with_a_key = w
        .register_as(&w.bob, device, 2, Some(hpke(&w.bob, device, 2, 9)), now())
        .await;
    let uploaded = w
        .upload
        .execute(
            &w.signed_in(&w.bob, None).await,
            device,
            guessed(phone()),
            batch(1),
            now(),
        )
        .await;

    for refused in [registered, with_a_key] {
        assert!(
            matches!(refused, Err(KeyDirectoryError::DeviceTaken)),
            "{:?}",
            refused.err()
        );
    }
    assert!(
        matches!(uploaded, Err(KeyDirectoryError::DeviceTaken)),
        "{uploaded:?}"
    );
    assert_eq!(w.store.find(device).await.unwrap(), alices);
    assert_eq!(w.notifier.joined().len(), 1, "alice's registration only");
}

/// The claim is how someone adds Alice's devices to a group: refused alike whatever keeps them out,
/// and before a package is taken.
#[tokio::test]
async fn a_claim_by_someone_the_owner_does_not_admit_is_refused_and_takes_nothing() {
    let peer_claimer = ActorUri::parse("https://idp.carol.test/users/carol_k2m9x").unwrap();
    let mut refusals = Vec::new();
    for kept_out in [BLOCKED, KEPT_OUT_BY_THE_SETTING] {
        let w = world();
        let device = DeviceId::generate();
        w.upload(&w.alice, device, batch(2)).await;
        w.reach.set(w.alice.id, &w.bob.actor_uri, kept_out);
        w.reach.set(w.alice.id, &peer_claimer, kept_out);

        for requester in [
            Requester::User(w.bob.id),
            Requester::Peer(peer_claimer.clone()),
        ] {
            let refused = w.claim_as(requester, &w.alice.actor_uri, None).await;
            refusals.push(format!("{:?}", refused.map(|_| ())));
        }
        assert_eq!(w.store.available(w.alice.id, device).await.unwrap(), 2);
        assert!(w.notifier.key_packages_low().is_empty());
    }
    assert_eq!(refusals, vec!["Err(Unreachable)"; 4]);
}

#[tokio::test]
async fn an_account_always_claims_its_own_packages() {
    let w = world();
    w.upload(&w.alice, DeviceId::generate(), batch(1)).await;
    w.reach
        .set(w.alice.id, &w.alice.actor_uri, KEPT_OUT_BY_THE_SETTING);

    let claim = w
        .claim_as(Requester::User(w.alice.id), &w.alice.actor_uri, None)
        .await;

    assert!(claim.is_ok(), "{:?}", claim.map(|_| ()));
}

#[tokio::test]
async fn a_claim_that_leaves_a_device_at_the_threshold_tells_the_owner_to_refill() {
    let w = world();
    w.upload(&w.alice, DeviceId::generate(), batch(5)).await;

    w.claim_as(Requester::User(w.bob.id), &w.alice.actor_uri, None)
        .await
        .unwrap();
    let above_the_threshold = w.notifier.key_packages_low();
    w.claim_as(Requester::User(w.bob.id), &w.alice.actor_uri, None)
        .await
        .unwrap();

    assert!(above_the_threshold.is_empty(), "4 left, over 3");
    assert_eq!(w.notifier.key_packages_low(), vec![w.alice.id]);
}

/// A contact's first add takes one of each device's, so every device of theirs reads the group.
#[tokio::test]
async fn a_claim_for_each_device_takes_the_oldest_package_of_every_device_that_has_one() {
    let w = world();
    let (laptop, phone) = (DeviceId::generate(), DeviceId::generate());
    w.upload(&w.alice, laptop, vec![package(1)]).await;
    w.upload(&w.alice, laptop, batch(5)).await;
    w.upload(&w.alice, phone, vec![package(9)]).await;
    let bob = Requester::User(w.bob.id);

    let first = w.claim.each_device(&bob, &w.alice.actor_uri).await.unwrap();
    let second = w.claim.each_device(&bob, &w.alice.actor_uri).await.unwrap();

    let mut taken: Vec<_> = first
        .iter()
        .map(|c| (c.package.device, c.package.bytes.clone()))
        .collect();
    taken.sort_by_key(|(device, _)| device.as_uuid());
    let mut expected = vec![(laptop, package(1).bytes), (phone, package(9).bytes)];
    expected.sort_by_key(|(device, _)| device.as_uuid());
    assert_eq!(taken, expected);
    assert_eq!(
        second.iter().map(|c| c.package.device).collect::<Vec<_>>(),
        vec![laptop],
        "the phone has none left"
    );
    assert_eq!(
        w.notifier.key_packages_low(),
        vec![w.alice.id],
        "the phone ran out"
    );
}

#[tokio::test]
async fn a_claim_for_each_device_elsewhere_is_asked_of_its_instance() {
    let w = world();

    let claims = w
        .claim
        .each_device(&Requester::User(w.alice.id), &w.carol.actor_uri)
        .await
        .unwrap();

    assert_eq!(claims, vec![w.carols_claim.clone()]);
    assert_eq!(
        w.remote.asked_each(),
        vec![(w.alice.actor_uri.clone(), w.carol.actor_uri.clone())]
    );
}

#[tokio::test]
async fn a_claim_for_each_device_is_refused_as_a_claim_is() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(2)).await;
    w.reach.set(w.alice.id, &w.bob.actor_uri, BLOCKED);
    let peer = ActorUri::parse("https://idp.carol.test/users/carol_k2m9x").unwrap();

    let refused = w
        .claim
        .each_device(&Requester::User(w.bob.id), &w.alice.actor_uri)
        .await;
    let empty = w
        .claim
        .each_device(&Requester::User(w.alice.id), &w.bob.actor_uri)
        .await;
    let peer_elsewhere = w
        .claim
        .each_device(&Requester::Peer(peer), &w.carol.actor_uri)
        .await;

    assert!(
        matches!(refused, Err(KeyDirectoryError::Unreachable)),
        "{refused:?}"
    );
    assert_eq!(w.store.available(w.alice.id, device).await.unwrap(), 2);
    assert!(
        matches!(empty, Err(KeyDirectoryError::NoKeyPackage)),
        "{empty:?}"
    );
    assert!(
        matches!(peer_elsewhere, Err(KeyDirectoryError::PeerMustTargetLocal)),
        "{peer_elsewhere:?}"
    );
}

/// The owner's live devices refill then, so the next claim finds one.
#[tokio::test]
async fn a_claim_that_finds_no_package_tells_the_owner_to_refill() {
    let w = world();

    let empty = w
        .claim_as(Requester::User(w.bob.id), &w.alice.actor_uri, None)
        .await;

    assert!(
        matches!(empty, Err(KeyDirectoryError::NoKeyPackage)),
        "{empty:?}"
    );
    assert_eq!(w.notifier.key_packages_low(), vec![w.alice.id]);
}

#[tokio::test]
async fn a_device_is_recorded_under_the_label_of_its_first_registration() {
    let w = world();
    let (device, bearer) = (DeviceId::generate(), w.signed_in(&w.alice, None).await);

    w.register
        .execute(&bearer, device, key(1), None, &guessed(phone()), now())
        .await
        .unwrap();
    w.register
        .execute(&bearer, device, key(1), None, &unlabelled(), now())
        .await
        .unwrap();

    assert_eq!(w.store.find(device).await.unwrap().unwrap().label, phone());
}

#[tokio::test]
async fn an_upload_names_a_device_registered_unnamed_and_no_other() {
    let w = world();
    let (unnamed, named) = (DeviceId::generate(), DeviceId::generate());
    let bearer = w.signed_in(&w.alice, None).await;
    let laptop = DeviceLabel::from_client("Firefox on Linux", "laptop", "browser").unwrap();
    for (device, label) in [(unnamed, DeviceLabel::unknown()), (named, laptop.clone())] {
        w.register
            .execute(&bearer, device, key(1), None, &guessed(label), now())
            .await
            .unwrap();
    }

    for device in [unnamed, named] {
        w.upload
            .execute(
                &w.signed_in(&w.alice, Some(device)).await,
                device,
                guessed(phone()),
                batch(1),
                now(),
            )
            .await
            .unwrap();
    }

    let found = |device| w.store.find(device);
    assert_eq!(found(unnamed).await.unwrap().unwrap().label, phone());
    assert_eq!(found(named).await.unwrap().unwrap().label, laptop);
}

#[tokio::test]
async fn a_registration_names_a_device_recorded_unnamed_as_an_upload_would() {
    let w = world();
    let device = DeviceId::generate();
    w.upload(&w.alice, device, batch(1)).await;
    w.store
        .stash(
            w.alice.id,
            device,
            &LabelWrite::Always(DeviceLabel::unknown()),
            &[],
        )
        .await
        .unwrap();

    w.register
        .execute(
            &w.signed_in(&w.alice, Some(device)).await,
            device,
            key(1),
            None,
            &guessed(phone()),
            now(),
        )
        .await
        .unwrap();

    assert_eq!(w.store.find(device).await.unwrap().unwrap().label, phone());
}

#[tokio::test]
async fn a_label_the_client_composed_follows_the_device_through_registrations_and_uploads() {
    let w = world();
    let device = DeviceId::generate();
    let bearer = w.signed_in(&w.alice, Some(device)).await;
    let composed =
        |name: &str, client: &str| DeviceLabel::from_client(name, "laptop", client).unwrap();
    let label = || async { w.store.find(device).await.unwrap().unwrap().label };

    w.register
        .execute(
            &bearer,
            device,
            key(1),
            None,
            &BroughtLabel::Composed(composed("Chrome on Windows", "browser")),
            now(),
        )
        .await
        .unwrap();
    let registered = label().await;
    w.register
        .execute(
            &bearer,
            device,
            key(1),
            None,
            &BroughtLabel::Composed(composed("Chrome on Windows 11", "browser")),
            now(),
        )
        .await
        .unwrap();
    let renewed = label().await;
    let app = composed("ThinkPad X1 Carbon Gen 9 (alice-thinkpad)", "app");
    w.upload
        .execute(
            &bearer,
            device,
            BroughtLabel::Composed(app.clone()),
            batch(1),
            now(),
        )
        .await
        .unwrap();
    let uploaded = label().await;
    w.upload
        .execute(&bearer, device, guessed(phone()), batch(1), now())
        .await
        .unwrap();

    assert_eq!(registered, composed("Chrome on Windows", "browser"));
    assert_eq!(renewed, composed("Chrome on Windows 11", "browser"));
    assert_eq!(uploaded, app);
    assert_eq!(
        label().await,
        app,
        "a User-Agent never renames a named device"
    );
}

mod push {
    use domain::e2ee::testing::{InMemoryApprovalRequests, RecordingPushRelays};
    use domain::e2ee::{
        ApprovalRequest, ApprovalRequests, DeviceRequired, Happened, PushAlert, PushNotice,
        PushRegistration, PushRegistrations, PushRelay, PushToken,
    };

    use super::*;

    fn registration() -> PushRegistration {
        PushRegistration {
            relay: PushRelay::parse("https://exp.host/--/api/v2/push/send").unwrap(),
            token: PushToken::parse("ExponentPushToken[phone]").unwrap(),
        }
    }

    fn register(w: &World) -> RegisterPush {
        RegisterPush::new(w.store.clone(), w.sessions.clone())
    }

    fn unregister(w: &World) -> UnregisterPush {
        UnregisterPush::new(w.store.clone(), w.sessions.clone())
    }

    #[tokio::test]
    async fn a_device_registers_its_pushes_from_its_own_session_then_removes_them() {
        let w = world();
        let phone = DeviceId::generate();
        w.register_as(&w.alice, phone, 1, None, now())
            .await
            .unwrap();
        let bearer = w.signed_in(&w.alice, Some(phone)).await;

        register(&w)
            .execute(&bearer, phone, &registration(), now())
            .await
            .unwrap();
        let held = w.store.held(w.alice.id).await.unwrap();
        unregister(&w).execute(&bearer, phone).await.unwrap();

        assert_eq!(held, vec![(phone, registration())]);
        assert!(w.store.held(w.alice.id).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_session_that_named_no_device_or_another_registers_nothing() {
        let w = world();
        let (phone, laptop) = (DeviceId::generate(), DeviceId::generate());
        w.register_as(&w.alice, phone, 1, None, now())
            .await
            .unwrap();
        w.register_as(&w.alice, laptop, 2, None, now())
            .await
            .unwrap();
        let (unnamed, laptops) = (
            w.signed_in(&w.alice, None).await,
            w.signed_in(&w.alice, Some(laptop)).await,
        );

        let none = register(&w)
            .execute(&unnamed, phone, &registration(), now())
            .await;
        let another = register(&w)
            .execute(&laptops, phone, &registration(), now())
            .await;

        assert!(
            matches!(none, Err(KeyDirectoryError::DeviceRequired(DeviceRequired))),
            "{none:?}"
        );
        assert!(
            matches!(another, Err(KeyDirectoryError::NotTheSessionsDevice)),
            "{another:?}"
        );
        assert!(w.store.held(w.alice.id).await.unwrap().is_empty());
    }

    fn at_token(token: &str) -> PushRegistration {
        PushRegistration {
            relay: PushRelay::parse("https://exp.host/--/api/v2/push/send").unwrap(),
            token: PushToken::parse(token).unwrap(),
        }
    }

    /// Alice's phone, approved by her words and signed in, with its registration; her tablet,
    /// approved too but signed out; a laptop nobody approved, signed in and registered.
    struct Told {
        w: World,
        store: Arc<InMemoryKeyDirectory>,
        requests: Arc<InMemoryApprovalRequests>,
        relays: Arc<RecordingPushRelays>,
        notify: NotifyDevices,
        phone: DeviceId,
        laptop: DeviceId,
    }

    async fn told() -> Told {
        let w = world();
        let keys = Arc::new(InMemoryArchive::default());
        let requests = Arc::new(InMemoryApprovalRequests::default());
        let store =
            Arc::new(InMemoryKeyDirectory::keyed_by(keys.clone()).relaying(requests.clone()));
        let (phone, tablet, laptop) = (
            DeviceId::generate(),
            DeviceId::generate(),
            DeviceId::generate(),
        );
        let unnamed = w.signed_in(&w.alice, None).await;
        for (device, root) in [(phone, 1), (tablet, 2), (laptop, 3)] {
            w.registering_over(store.clone())
                .execute(&unnamed, device, key(root), None, &unlabelled(), now())
                .await
                .unwrap();
        }
        keys.replace(w.alice.id, &first_history_key(), phone, now())
            .await
            .unwrap();
        for device in [phone, tablet] {
            store
                .approved_by_words(w.alice.id, device, &first_history_key())
                .await;
        }
        for (device, token) in [
            (phone, "ExponentPushToken[phone]"),
            (tablet, "ExponentPushToken[tablet]"),
            (laptop, "ExponentPushToken[laptop]"),
        ] {
            store
                .set(w.alice.id, device, Some(device), &at_token(token), now())
                .await
                .unwrap();
        }
        w.signed_in(&w.alice, Some(phone)).await;
        w.signed_in(&w.alice, Some(laptop)).await;
        let relays = Arc::new(RecordingPushRelays::default());
        let notify = NotifyDevices::new(
            store.clone(),
            requests.clone(),
            w.sessions.clone(),
            store.clone(),
            relays.clone(),
        );
        Told {
            w,
            store,
            requests,
            relays,
            notify,
            phone,
            laptop,
        }
    }

    impl Told {
        fn alert(&self, device: DeviceId, what: Happened) -> PushAlert {
            PushAlert {
                owner: self.w.alice.id,
                device,
                what,
            }
        }
    }

    #[tokio::test]
    async fn a_device_asking_a_code_wakes_the_approved_phone_signed_in_and_no_other() {
        let t = told().await;

        t.notify
            .execute(t.alert(t.laptop, Happened::AsksACode), now())
            .await;
        t.notify
            .execute(t.alert(t.laptop, Happened::AsksToStartOver), now())
            .await;

        assert_eq!(
            t.relays.tokens_sent(),
            vec![
                (
                    "ExponentPushToken[phone]".to_owned(),
                    PushNotice::DeviceWaiting
                ),
                ("ExponentPushToken[phone]".to_owned(), PushNotice::StartOver),
            ]
        );
    }

    #[tokio::test]
    async fn an_arrival_is_told_only_while_the_device_still_waits() {
        let t = told().await;
        t.notify
            .execute(t.alert(t.laptop, Happened::Arrived), now())
            .await;
        let laptop = t.store.find(t.laptop).await.unwrap().unwrap();
        t.requests
            .open(&ApprovalRequest::open_for(&laptop, now()).unwrap())
            .await
            .unwrap();

        t.notify
            .execute(t.alert(t.laptop, Happened::Arrived), now())
            .await;
        t.notify
            .execute(t.alert(t.phone, Happened::Arrived), now())
            .await;

        assert_eq!(
            t.relays.tokens_sent(),
            vec![(
                "ExponentPushToken[phone]".to_owned(),
                PushNotice::DeviceWaiting
            )]
        );
    }

    #[tokio::test]
    async fn a_registration_the_relay_no_longer_reaches_is_forgotten() {
        let t = told().await;
        t.relays
            .no_longer_reaching(&PushToken::parse("ExponentPushToken[phone]").unwrap());

        t.notify
            .execute(t.alert(t.laptop, Happened::AsksACode), now())
            .await;

        let held = t.store.held(t.w.alice.id).await.unwrap();
        assert!(
            held.iter().all(|(device, _)| *device != t.phone),
            "{held:?}"
        );
        assert_eq!(held.len(), 2);
    }
}

mod message_pushes {
    use domain::e2ee::testing::{RecordingPushRelays, VisiblePushSealer};
    use domain::e2ee::{PushRegistration, PushRegistrations, PushRelay, PushToken};
    use domain::messaging::testing::InMemoryMessaging;
    use domain::messaging::{
        ConversationKind, Conversations, DeliveryStatus, GroupName, Member, Message, MessageEvent,
        MlsCiphertext, Role,
    };
    use domain::presence::{PresenceBoard, PresenceState};
    use domain::{ConversationId, MessageId};

    use super::*;

    fn at_token(token: &str) -> PushRegistration {
        PushRegistration {
            relay: PushRelay::parse("https://exp.host/--/api/v2/push/send").unwrap(),
            token: PushToken::parse(token).unwrap(),
        }
    }

    /// Alice's phone, approved, signed in and holding an HPKE key; her tablet, approved and
    /// signed in, with no HPKE key; a laptop nobody approved, signed in with a key. Each
    /// registered.
    struct Pushing {
        w: World,
        store: Arc<InMemoryKeyDirectory>,
        board: Arc<PresenceBoard>,
        messaging: Arc<InMemoryMessaging>,
        relays: Arc<RecordingPushRelays>,
        push: PushMessage,
        phone: DeviceId,
    }

    async fn pushing() -> Pushing {
        let w = world();
        let keys = Arc::new(InMemoryArchive::default());
        let store = Arc::new(InMemoryKeyDirectory::keyed_by(keys.clone()));
        let (phone, tablet, laptop) = (
            DeviceId::generate(),
            DeviceId::generate(),
            DeviceId::generate(),
        );
        let unnamed = w.signed_in(&w.alice, None).await;
        for (device, root, brought) in [
            (phone, 1, Some(hpke(&w.alice, phone, 1, 11))),
            (tablet, 2, None),
            (laptop, 3, Some(hpke(&w.alice, laptop, 3, 13))),
        ] {
            w.registering_over(store.clone())
                .execute(&unnamed, device, key(root), brought, &unlabelled(), now())
                .await
                .unwrap();
        }
        keys.replace(w.alice.id, &first_history_key(), phone, now())
            .await
            .unwrap();
        for device in [phone, tablet] {
            store
                .approved_by_words(w.alice.id, device, &first_history_key())
                .await;
        }
        for (device, token) in [
            (phone, "ExponentPushToken[phone]"),
            (tablet, "ExponentPushToken[tablet]"),
            (laptop, "ExponentPushToken[laptop]"),
        ] {
            store
                .set(w.alice.id, device, Some(device), &at_token(token), now())
                .await
                .unwrap();
            w.signed_in(&w.alice, Some(device)).await;
        }
        let board = Arc::new(PresenceBoard::default());
        let messaging = Arc::new(InMemoryMessaging::default());
        let relays = Arc::new(RecordingPushRelays::default());
        let push = PushMessage::new(
            Arc::new(InMemoryAccounts::with([w.alice.clone(), w.bob.clone()])),
            messaging.clone(),
            board.clone(),
            store.clone(),
            w.sessions.clone(),
            store.clone(),
            Arc::new(VisiblePushSealer),
            relays.clone(),
        );
        Pushing {
            w,
            store,
            board,
            messaging,
            relays,
            push,
            phone,
        }
    }

    fn sent(by: &Account, conversation: ConversationId, kind: ConversationKind) -> MessageEvent {
        MessageEvent {
            message: Message {
                id: MessageId::generate(),
                conversation,
                sender: by.actor_uri.clone(),
                ciphertext: MlsCiphertext::parse(vec![7; 300]).unwrap(),
                activity_uri: "https://idp.test/activities/1".into(),
                delivery: DeliveryStatus::Delivered,
                created_at: now(),
                edited_at: None,
                reply_to: None,
                attachments: Vec::new(),
            },
            kind,
            sender_address: by.username.clone(),
            sender_display_name: Some("Bob".into()),
            client_id: None,
        }
    }

    impl Pushing {
        fn bobs_message(&self) -> MessageEvent {
            sent(
                &self.w.bob,
                ConversationId::generate(),
                ConversationKind::Dm,
            )
        }

        /// What the visible sealer writes of the whole message, but its ciphertext.
        fn whole(&self, event: &MessageEvent, group: &str) -> String {
            format!("{} message {} {group} ", self.phone, event.message.id)
        }

        fn sealed_to_the_phone_only(&self) -> String {
            let sent = self.relays.sealed_sent();
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert_eq!(sent[0].0, "ExponentPushToken[phone]");
            sent[0].1.clone()
        }
    }

    #[tokio::test]
    async fn a_message_goes_sealed_to_the_approved_phone_signed_in_with_an_hpke_key_only() {
        let p = pushing().await;
        let event = p.bobs_message();

        p.push.execute(p.w.alice.id, &event, now()).await;

        let sealed = p.sealed_to_the_phone_only();
        assert!(sealed.starts_with(&p.whole(&event, "-")), "{sealed}");
        assert!(p.relays.tokens_sent().is_empty());
    }

    #[tokio::test]
    async fn the_senders_own_copy_and_a_busy_recipient_wake_no_phone() {
        let p = pushing().await;
        let own = sent(&p.w.alice, ConversationId::generate(), ConversationKind::Dm);

        p.push.execute(p.w.alice.id, &own, now()).await;
        p.board.set(&p.w.alice.actor_uri, PresenceState::Dnd);
        p.push.execute(p.w.alice.id, &p.bobs_message(), now()).await;

        assert!(p.relays.sealed_sent().is_empty());
    }

    #[tokio::test]
    async fn a_group_message_carries_the_groups_name() {
        let p = pushing().await;
        let roster = [&p.w.alice, &p.w.bob].map(|who| Member {
            actor_uri: who.actor_uri.clone(),
            role: Role::Member,
        });
        let group = p
            .messaging
            .create_group(Some(&GroupName::parse("Hikers").unwrap()), &roster)
            .await
            .unwrap();
        let event = sent(&p.w.bob, group.id, ConversationKind::Group);

        p.push.execute(p.w.alice.id, &event, now()).await;

        let sealed = p.sealed_to_the_phone_only();
        assert!(sealed.starts_with(&p.whole(&event, "Hikers")), "{sealed}");
    }

    #[tokio::test]
    async fn a_message_too_large_for_a_push_goes_as_its_ids() {
        let p = pushing().await;
        p.relays.taking_at_most(200);
        let event = p.bobs_message();

        p.push.execute(p.w.alice.id, &event, now()).await;

        assert_eq!(
            p.sealed_to_the_phone_only(),
            format!("{} message-ref {}", p.phone, event.message.id)
        );
    }

    #[tokio::test]
    async fn a_registration_the_relay_no_longer_reaches_is_forgotten() {
        let p = pushing().await;
        p.relays
            .no_longer_reaching(&PushToken::parse("ExponentPushToken[phone]").unwrap());

        p.push.execute(p.w.alice.id, &p.bobs_message(), now()).await;

        let held = p.store.held(p.w.alice.id).await.unwrap();
        assert!(
            held.iter().all(|(device, _)| *device != p.phone),
            "{held:?}"
        );
        assert_eq!(held.len(), 2);
    }
}
