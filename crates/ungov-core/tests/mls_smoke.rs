//! Phase 6 VERIFY (Appendix C): MDK builds against our `nostr`, keys MLS identities with Nostr
//! keys, and keeps its state in SQLCipher under a caller-given key (guide 11.3 "Storage").
//! The transport is a pass-through stand-in; the Nostr peeler comes with group chats.

use std::sync::Arc;

use async_trait::async_trait;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::GroupRecoveryMessage;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, GroupEvent, SendIntent, SendResult};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, PeeledContent, PeeledMessage};
use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use nostr::event::FinalizeEvent;
use nostr::key::Keys;
use sha2::{Digest, Sha256};
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

struct NostrSigner(Keys);

impl AccountIdentityProofSigner for NostrSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        let event = request
            .proof_event()?
            .finalize(&self.0)
            .map_err(|e| e.to_string())?;
        Ok(event.sig.to_bytes())
    }
}

fn id_of(bytes: &[u8]) -> MessageId {
    MessageId::new(Sha256::digest(bytes)[..16].to_vec())
}

fn carried(payload: &EncryptedPayload, envelope: TransportEnvelope) -> TransportMessage {
    TransportMessage {
        id: id_of(&payload.ciphertext),
        payload: payload.ciphertext.clone(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("smoke".into()),
        envelope,
    }
}

/// Hands MLS bytes through unchanged.
struct PassThrough;

#[async_trait]
impl TransportPeeler for PassThrough {
    async fn wrap_group_recovery(
        &self,
        _message: &GroupRecoveryMessage,
        _recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        Err(PeelerError::Malformed("not used in the smoke test".into()))
    }

    async fn peel_group_message(
        &self,
        msg: &PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.message.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage {
                bytes: msg.message.payload.clone(),
            },
            origin: msg.message.clone(),
        })
    }

    async fn peel_welcome(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::Welcome {
                created_at: None,
                bytes: msg.payload.clone(),
                key_package_event_id: None,
            },
            origin: msg.clone(),
        })
    }

    async fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(carried(
            payload,
            TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        ))
    }

    async fn wrap_welcome(
        &self,
        payload: &EncryptedPayload,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(carried(
            payload,
            TransportEnvelope::Welcome {
                recipient: recipient.clone(),
            },
        ))
    }
}

fn engine(storage: SqliteAccountStorage, keys: &Keys) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(keys.public_key().to_bytes().to_vec())
        .account_identity_proof_signer(Arc::new(NostrSigner(keys.clone())))
        .feature_registry(FeatureRegistry::new())
        .peeler(Box::new(PassThrough))
        .build()
        .expect("engine")
}

fn routed(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    }
}

#[tokio::test]
async fn two_nostr_keys_share_a_group_on_encrypted_storage() {
    let dir = tempfile::tempdir().unwrap();
    let alice_path = dir.path().join("alice-mls.db");
    let key = SqlCipherKey::raw([7; 32]);
    let (alice_keys, bob_keys) = (Keys::generate(), Keys::generate());
    let mut alice = engine(
        SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap(),
        &alice_keys,
    );
    let mut bob = engine(
        SqliteAccountStorage::open_encrypted(dir.path().join("bob-mls.db"), &key).unwrap(),
        &bob_keys,
    );

    let bob_kp = bob.fresh_key_package().await.expect("bob key package");
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: String::new(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .expect("create group");
    let welcome = match created {
        SendResult::FoundingGroupCreated { mut welcomes } => welcomes.remove(0),
        other => panic!("expected FoundingGroupCreated, got {other:?}"),
    };
    bob.join_welcome(welcome).await.expect("bob joins");
    assert_eq!(alice.members(&group_id).unwrap().len(), 2);
    assert_eq!(
        bob.self_id(),
        MemberId::new(bob_keys.public_key().to_bytes().to_vec())
    );

    let payload = MarmotAppEvent::new(
        alice_keys.public_key().to_hex(),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "hello group".to_string(),
    )
    .encode()
    .unwrap();
    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let SendResult::ApplicationMessage { msg, .. } = sent else {
        panic!("expected an application message, got {sent:?}");
    };
    assert!(!msg.payload.windows(11).any(|w| w == b"hello group"));
    bob.drain_events();
    let outcome = bob.ingest(routed(msg, &group_id)).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed), "{outcome:?}");
    let got: Vec<_> = bob
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            GroupEvent::MessageReceived {
                sender, payload, ..
            } => Some((sender, MarmotAppEvent::decode(&payload).unwrap().content)),
            _ => None,
        })
        .collect();
    assert_eq!(got, [(alice.self_id(), "hello group".to_string())]);

    drop((alice, bob));
    let bytes = std::fs::read(&alice_path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3\0"));
    assert!(
        SqliteAccountStorage::open_encrypted(&alice_path, &SqlCipherKey::raw([8; 32])).is_err()
    );
    assert!(SqliteAccountStorage::open_encrypted(&alice_path, &key).is_ok());
}
