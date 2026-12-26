//! Signal-like Double Ratchet session engine (`RatchetSession`).
//!
//! Combines:
//! - Initial X25519 + `HKDF-SHA256` root/chain derivation
//! - Per-message symmetric ratchet (`HMAC-SHA256`) for forward secrecy on every message/chunk
//! - Per-turn X25519 DH ratchet for post-compromise security
//! - `ChaCha20-Poly1305` AEAD with authenticated headers
//! - Atomic state updates on decrypt (forged/corrupted packets never corrupt live state)

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

use crate::aead::{decrypt_with_message_key, encrypt_with_message_key};
use crate::error::CryptoError;
use crate::kdf::{kdf_chain, kdf_initial_with_psk, kdf_root};
use crate::keys::{ChainKey, DhKeyPair, MessageKey, PublicKeyBytes, RootKey, SecretKeyBytes};

/// Fixed wire size of [`RatchetHeader`]: 32-byte X25519 pubkey + 4-byte `prev_chain_len` + 4-byte `msg_num`.
pub const RATCHET_HEADER_LEN: usize = 40;

/// Maximum number of skipped message keys allowed in a single receive step.
pub const MAX_SKIP: usize = 256;

/// Maximum total skipped message keys retained in memory per session.
const MAX_SKIPPED_CACHE: usize = 1024;

/// Authenticated header attached to every Double Ratchet encrypted message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetHeader {
    /// Sender's current ephemeral X25519 ratchet public key.
    pub dh_public: PublicKeyBytes,
    /// Number of messages sent in the previous sending chain (`PN`).
    pub prev_chain_len: u32,
    /// Message index within the current sending chain (`N`).
    pub msg_num: u32,
}

impl RatchetHeader {
    /// Encodes this header into its canonical 40-byte big-endian representation.
    pub fn to_bytes(&self) -> [u8; RATCHET_HEADER_LEN] {
        let mut buf = [0u8; RATCHET_HEADER_LEN];
        buf[..32].copy_from_slice(self.dh_public.as_bytes());
        buf[32..36].copy_from_slice(&self.prev_chain_len.to_be_bytes());
        buf[36..40].copy_from_slice(&self.msg_num.to_be_bytes());
        buf
    }

    /// Decodes a 40-byte canonical header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != RATCHET_HEADER_LEN {
            return Err(CryptoError::InvalidMessageFormat);
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&bytes[..32]);
        let prev_chain_len = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let msg_num = u32::from_be_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        Ok(Self {
            dh_public: PublicKeyBytes::new(pk),
            prev_chain_len,
            msg_num,
        })
    }
}

/// Encrypted payload produced by [`RatchetSession::encrypt`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMessage {
    /// Authenticated ratchet header.
    pub header: RatchetHeader,
    /// `ChaCha20-Poly1305` ciphertext including the 16-byte Poly1305 tag.
    pub ciphertext: Vec<u8>,
}

impl EncryptedMessage {
    /// Encodes into `[40-byte header][ciphertext]` suitable for `Envelope.encrypted_payload`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RATCHET_HEADER_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.header.to_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decodes from `[40-byte header][ciphertext]`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < RATCHET_HEADER_LEN + 16 {
            return Err(CryptoError::InvalidMessageFormat);
        }
        let header = RatchetHeader::from_bytes(&bytes[..RATCHET_HEADER_LEN])?;
        let ciphertext = bytes[RATCHET_HEADER_LEN..].to_vec();
        Ok(Self { header, ciphertext })
    }
}

impl fmt::Debug for EncryptedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedMessage")
            .field("header", &self.header)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Signal-like Double Ratchet session state.
///
/// All secret keys (`dh_self`, `root_key`, `send_chain`, `recv_chain`, `skipped_keys`)
/// implement `ZeroizeOnDrop` and are scrubbed from RAM when dropped.
pub struct RatchetSession {
    dh_self: DhKeyPair,
    dh_remote: Option<PublicKeyBytes>,
    root_key: RootKey,
    send_chain: Option<ChainKey>,
    recv_chain: Option<ChainKey>,
    send_count: u32,
    recv_count: u32,
    prev_send_count: u32,
    dh_ratchet_epochs: u64,
    skipped_keys: HashMap<(PublicKeyBytes, u32), MessageKey>,
}

impl RatchetSession {
    /// Initializes the **Initiator** (Alice) side after obtaining the initial X25519
    /// `shared_secret` and the responder's initial ratchet `remote_public` key.
    pub fn init_initiator(
        shared_secret: SecretKeyBytes,
        remote_public: PublicKeyBytes,
    ) -> Result<Self, CryptoError> {
        Self::init_initiator_with_psk(shared_secret, remote_public, None)
    }

    /// Initializes the **Initiator** (Alice) side with an optional domain-separated channel `e2e_psk` (`ORBX-01`).
    pub fn init_initiator_with_psk(
        shared_secret: SecretKeyBytes,
        remote_public: PublicKeyBytes,
        e2e_psk: Option<&[u8; 32]>,
    ) -> Result<Self, CryptoError> {
        let (initial_rk, _initial_ck) = kdf_initial_with_psk(&shared_secret, e2e_psk)?;
        let dh_self = DhKeyPair::generate();
        let dh_out = dh_self.diffie_hellman(&remote_public)?;
        let (root_key, send_chain) = kdf_root(&initial_rk, &dh_out)?;

        Ok(Self {
            dh_self,
            dh_remote: Some(remote_public),
            root_key,
            send_chain: Some(send_chain),
            recv_chain: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            dh_ratchet_epochs: 1,
            skipped_keys: HashMap::new(),
        })
    }

    /// Initializes the **Responder** (Bob) side after computing `shared_secret` using
    /// `local_keypair` (whose public key was sent to the initiator in `HandshakeAck`).
    pub fn init_responder(
        shared_secret: SecretKeyBytes,
        local_keypair: DhKeyPair,
    ) -> Result<Self, CryptoError> {
        Self::init_responder_with_psk(shared_secret, local_keypair, None)
    }

    /// Initializes the **Responder** (Bob) side with an optional domain-separated channel `e2e_psk` (`ORBX-01`).
    pub fn init_responder_with_psk(
        shared_secret: SecretKeyBytes,
        local_keypair: DhKeyPair,
        e2e_psk: Option<&[u8; 32]>,
    ) -> Result<Self, CryptoError> {
        let (root_key, _initial_ck) = kdf_initial_with_psk(&shared_secret, e2e_psk)?;

        Ok(Self {
            dh_self: local_keypair,
            dh_remote: None,
            root_key,
            send_chain: None,
            recv_chain: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            dh_ratchet_epochs: 0,
            skipped_keys: HashMap::new(),
        })
    }

    /// Returns this peer's current X25519 ratchet public key.
    #[inline]
    pub const fn local_public_key(&self) -> PublicKeyBytes {
        self.dh_self.public_key()
    }

    /// Returns the last authenticated remote X25519 ratchet public key, if any.
    #[inline]
    pub const fn remote_public_key(&self) -> Option<PublicKeyBytes> {
        self.dh_remote
    }

    /// Returns the number of messages sent in the current sending chain.
    #[inline]
    pub const fn send_count(&self) -> u32 {
        self.send_count
    }

    /// Returns the number of messages received in the current receiving chain.
    #[inline]
    pub const fn recv_count(&self) -> u32 {
        self.recv_count
    }

    /// Returns how many DH ratchet steps have been completed in this session.
    #[inline]
    pub const fn dh_ratchet_epochs(&self) -> u64 {
        self.dh_ratchet_epochs
    }

    /// Encrypts `plaintext` by advancing the symmetric sending chain by one step.
    ///
    /// The derived single-use `MessageKey` is zeroized immediately after encryption.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<EncryptedMessage, CryptoError> {
        let current_send_chain = self
            .send_chain
            .as_ref()
            .ok_or(CryptoError::SessionNotReady)?;

        let next_send_count = self
            .send_count
            .checked_add(1)
            .ok_or(CryptoError::MessageCounterOverflow)?;

        let (next_ck, message_key) = kdf_chain(current_send_chain)?;

        let header = RatchetHeader {
            dh_public: self.dh_self.public_key(),
            prev_chain_len: self.prev_send_count,
            msg_num: self.send_count,
        };
        let header_bytes = header.to_bytes();

        let ciphertext =
            encrypt_with_message_key(&message_key, &header_bytes, plaintext, associated_data)?;

        self.send_chain = Some(next_ck);
        self.send_count = next_send_count;

        Ok(EncryptedMessage { header, ciphertext })
    }

    /// Decrypts `message` and advances the receiving (and on turn change, DH) ratchet.
    ///
    /// State mutations are staged and committed **only after** AEAD verification succeeds,
    /// guaranteeing that corrupted or forged packets cannot desynchronize the session.
    pub fn decrypt(
        &mut self,
        message: &EncryptedMessage,
        associated_data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let header_bytes = message.header.to_bytes();
        let skip_key = (message.header.dh_public, message.header.msg_num);

        // 1. Check previously skipped (out-of-order) message keys first.
        if let Some(mk) = self.skipped_keys.get(&skip_key) {
            let plaintext = decrypt_with_message_key(
                mk,
                &header_bytes,
                &message.ciphertext,
                associated_data,
            )?;
            self.skipped_keys.remove(&skip_key);
            return Ok(plaintext);
        }

        // 2. Same DH epoch: advance only the symmetric receive chain (staged).
        if self.dh_remote == Some(message.header.dh_public) {
            let recv_chain = self
                .recv_chain
                .as_ref()
                .ok_or(CryptoError::AuthenticationFailed)?;

            let (next_recv_chain, message_key, staged_skips) = stage_chain_advance(
                recv_chain,
                message.header.dh_public,
                self.recv_count,
                message.header.msg_num,
            )?;

            let plaintext = decrypt_with_message_key(
                &message_key,
                &header_bytes,
                &message.ciphertext,
                associated_data,
            )?;

            let next_recv_count = message
                .header
                .msg_num
                .checked_add(1)
                .ok_or(CryptoError::MessageCounterOverflow)?;

            self.recv_chain = Some(next_recv_chain);
            self.recv_count = next_recv_count;
            self.commit_skipped_keys(staged_skips);

            return Ok(plaintext);
        }

        // 3. New remote DH public key: perform staged DH ratchet step.
        let mut staged_skips = Vec::new();
        if let (Some(old_remote_dh), Some(old_recv_chain)) =
            (self.dh_remote, self.recv_chain.as_ref())
        {
            stage_skip_range(
                old_recv_chain,
                old_remote_dh,
                self.recv_count,
                message.header.prev_chain_len,
                &mut staged_skips,
            )?;
        }

        let dh_recv = self.dh_self.diffie_hellman(&message.header.dh_public)?;
        let (rk_after_recv, cand_recv_chain) = kdf_root(&self.root_key, &dh_recv)?;

        let (next_recv_chain, message_key, new_epoch_skips) = stage_chain_advance(
            &cand_recv_chain,
            message.header.dh_public,
            0,
            message.header.msg_num,
        )?;
        staged_skips.extend(new_epoch_skips);

        // Verify AEAD BEFORE rotating our own DH keypair or committing any state.
        let plaintext = decrypt_with_message_key(
            &message_key,
            &header_bytes,
            &message.ciphertext,
            associated_data,
        )?;

        let next_recv_count = message
            .header
            .msg_num
            .checked_add(1)
            .ok_or(CryptoError::MessageCounterOverflow)?;

        // Rotate our DH keypair and derive fresh sending chain (Post-Compromise Security).
        let new_dh_self = DhKeyPair::generate();
        let dh_send = new_dh_self.diffie_hellman(&message.header.dh_public)?;
        let (final_root_key, new_send_chain) = kdf_root(&rk_after_recv, &dh_send)?;

        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = next_recv_count;
        self.dh_remote = Some(message.header.dh_public);
        self.dh_self = new_dh_self;
        self.root_key = final_root_key;
        self.recv_chain = Some(next_recv_chain);
        self.send_chain = Some(new_send_chain);
        self.dh_ratchet_epochs = self.dh_ratchet_epochs.saturating_add(1);
        self.commit_skipped_keys(staged_skips);

        Ok(plaintext)
    }

    fn commit_skipped_keys(&mut self, staged: Vec<((PublicKeyBytes, u32), MessageKey)>) {
        for (key, mk) in staged {
            if self.skipped_keys.len() >= MAX_SKIPPED_CACHE {
                // Evict an arbitrary old entry to keep memory strictly bounded.
                if let Some(evict_key) = self.skipped_keys.keys().next().copied() {
                    self.skipped_keys.remove(&evict_key);
                }
            }
            self.skipped_keys.insert(key, mk);
        }
    }
}

impl fmt::Debug for RatchetSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetSession")
            .field("dh_self_pub", &self.dh_self.public_key())
            .field("dh_remote", &self.dh_remote)
            .field("send_count", &self.send_count)
            .field("recv_count", &self.recv_count)
            .field("dh_ratchet_epochs", &self.dh_ratchet_epochs)
            .field("skipped_keys_cached", &self.skipped_keys.len())
            .finish()
    }
}

/// Advances a cloned chain key from `start_index` up to `target_index`, returning
/// `(next_chain_after_target, target_message_key, skipped_keys_before_target)`.
fn stage_chain_advance(
    initial_chain: &ChainKey,
    dh_public: PublicKeyBytes,
    start_index: u32,
    target_index: u32,
) -> Result<(ChainKey, MessageKey, Vec<((PublicKeyBytes, u32), MessageKey)>), CryptoError> {
    if target_index < start_index {
        return Err(CryptoError::AuthenticationFailed);
    }
    let skip_delta = target_index - start_index;
    if skip_delta as usize > MAX_SKIP {
        return Err(CryptoError::TooManySkippedMessages {
            requested: skip_delta,
            max: MAX_SKIP,
        });
    }

    let mut ck = initial_chain.clone_secret();
    let mut skipped = Vec::with_capacity(skip_delta as usize);

    for idx in start_index..target_index {
        let (next_ck, mk) = kdf_chain(&ck)?;
        skipped.push(((dh_public, idx), mk));
        ck = next_ck;
    }

    let (final_ck, target_mk) = kdf_chain(&ck)?;
    Ok((final_ck, target_mk, skipped))
}

/// Stages skipped message keys for `[start_index..end_index)` when transitioning
/// away from a previous receiving chain.
fn stage_skip_range(
    initial_chain: &ChainKey,
    dh_public: PublicKeyBytes,
    start_index: u32,
    end_index: u32,
    out: &mut Vec<((PublicKeyBytes, u32), MessageKey)>,
) -> Result<(), CryptoError> {
    if end_index < start_index {
        return Ok(());
    }
    let delta = end_index - start_index;
    if delta as usize > MAX_SKIP {
        return Err(CryptoError::TooManySkippedMessages {
            requested: delta,
            max: MAX_SKIP,
        });
    }

    let mut ck = initial_chain.clone_secret();
    for idx in start_index..end_index {
        let (next_ck, mk) = kdf_chain(&ck)?;
        out.push(((dh_public, idx), mk));
        ck = next_ck;
    }
    Ok(())
}
