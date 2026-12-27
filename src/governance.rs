use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::crypto::SignatureSuite;
use crate::types::{AccountId, BlockHeight, SwalError};

/// Security alert emitted when any transaction touches a registered honeypot trap address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: u64,
    pub height: BlockHeight,
    pub actor: AccountId,
    pub honeypot: AccountId,
    pub action: String,
    pub auto_slashed: bool,
}

/// Single authority signature approving a governance action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceApproval {
    pub signer: AccountId,
    pub signature: SignatureSuite,
}

impl GovernanceApproval {
    #[must_use]
    pub fn sign_ed25519(signing_key: &SigningKey, msg: &[u8]) -> Self {
        Self {
            signer: AccountId(signing_key.verifying_key().to_bytes()),
            signature: SignatureSuite::sign_ed25519(signing_key, msg),
        }
    }
}

/// M-of-N multisig authority set replacing any single point of failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoritySet {
    pub members: BTreeSet<AccountId>,
    pub threshold: u8,
}

impl AuthoritySet {
    pub fn new(members: Vec<AccountId>, threshold: u8) -> Result<Self, SwalError> {
        let set: BTreeSet<AccountId> = members.into_iter().collect();
        let count = set.len();
        if count == 0 || threshold == 0 || usize::from(threshold) > count {
            return Err(SwalError::InvalidAuthoritySet {
                members: count,
                threshold,
            });
        }
        Ok(Self {
            members: set,
            threshold,
        })
    }

    #[must_use]
    pub fn contains(&self, account: &AccountId) -> bool {
        self.members.contains(account)
    }

    /// Verifies that at least `threshold` distinct authorized members signed `domain_msg`.
    pub fn verify_multisig(
        &self,
        domain_msg: &[u8],
        approvals: &[GovernanceApproval],
    ) -> Result<(), SwalError> {
        let mut valid_signers: BTreeSet<AccountId> = BTreeSet::new();
        for approval in approvals {
            if !self.members.contains(&approval.signer) {
                continue;
            }
            if approval
                .signature
                .verify_strict(&approval.signer, domain_msg)
                .is_ok()
            {
                valid_signers.insert(approval.signer);
            }
        }
        if valid_signers.len() < usize::from(self.threshold) {
            return Err(SwalError::InsufficientMultisigApprovals {
                valid: valid_signers.len(),
                required: self.threshold,
            });
        }
        Ok(())
    }

    /// Returns ordered member list for deterministic round-robin consensus scheduling.
    #[must_use]
    pub fn ordered_members(&self) -> Vec<AccountId> {
        self.members.iter().copied().collect()
    }
}

/// Selective subsystem circuit breaker controlled exclusively by M-of-N multisig.
///
/// **Explicit Non-Confiscation Guarantee:**
/// `PauseFlags` can only temporarily halt new executions of selected subsystems until
/// `auto_resume_height` (timelock). No flag or governance instruction can seize, burn,
/// or unilaterally transfer any user's balances.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseFlags {
    pub pause_amm: bool,
    pub pause_attestations: bool,
    pub pause_transfers: bool,
    /// Mandatory automatic recovery height so pauses cannot become permanent.
    pub auto_resume_height: Option<BlockHeight>,
}

impl PauseFlags {
    #[must_use]
    pub fn any_active(&self, current_height: BlockHeight) -> bool {
        if self.is_expired(current_height) {
            return false;
        }
        self.pause_amm || self.pause_attestations || self.pause_transfers
    }

    #[must_use]
    pub fn is_expired(&self, current_height: BlockHeight) -> bool {
        self.auto_resume_height
            .is_some_and(|resume| current_height >= resume)
    }

    #[must_use]
    pub fn is_amm_paused(&self, current_height: BlockHeight) -> bool {
        !self.is_expired(current_height) && self.pause_amm
    }

    #[must_use]
    pub fn is_attestations_paused(&self, current_height: BlockHeight) -> bool {
        !self.is_expired(current_height) && self.pause_attestations
    }

    #[must_use]
    pub fn is_transfers_paused(&self, current_height: BlockHeight) -> bool {
        !self.is_expired(current_height) && self.pause_transfers
    }

    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        out.push(u8::from(self.pause_amm));
        out.push(u8::from(self.pause_attestations));
        out.push(u8::from(self.pause_transfers));
        match self.auto_resume_height {
            None => out.push(0),
            Some(h) => {
                out.push(1);
                out.extend_from_slice(&h.get().to_le_bytes());
            }
        }
    }
}

/// Deterministic proposer scheduler with automatic liveness fallback to `standby_proposer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposerSchedule {
    pub slot_timeout_ms: u64,
}

impl ProposerSchedule {
    #[must_use]
    pub const fn new(slot_timeout_ms: u64) -> Self {
        Self { slot_timeout_ms }
    }

    /// Selects the active proposer for `height`.
    ///
    /// - Primary: deterministic round-robin index `height % N`.
    /// - Liveness fallback: if `elapsed_ms >= slot_timeout_ms`, automatically rotates
    ///   to `standby_proposer` (`(height + rotations) % N`) so the chain never stalls.
    pub fn select_proposer(
        &self,
        authorities: &AuthoritySet,
        height: BlockHeight,
        elapsed_ms: u64,
    ) -> Result<(AccountId, bool), SwalError> {
        let members = authorities.ordered_members();
        let n = u64::try_from(members.len()).map_err(|_| SwalError::ArithmeticOverflow)?;
        if n == 0 {
            return Err(SwalError::InvalidAuthoritySet {
                members: 0,
                threshold: authorities.threshold,
            });
        }

        let base_idx = height
            .get()
            .checked_rem(n)
            .ok_or(SwalError::ArithmeticOverflow)?;

        let (offset, is_fallback) =
            if self.slot_timeout_ms > 0 && elapsed_ms >= self.slot_timeout_ms {
                let rotations = elapsed_ms
                    .checked_div(self.slot_timeout_ms)
                    .ok_or(SwalError::ArithmeticOverflow)?;
                (rotations, true)
            } else {
                (0, false)
            };

        let idx_u64 = base_idx
            .checked_add(offset)
            .and_then(|v| v.checked_rem(n))
            .ok_or(SwalError::ArithmeticOverflow)?;
        let idx = usize::try_from(idx_u64).map_err(|_| SwalError::ArithmeticOverflow)?;
        let Some(&proposer) = members.get(idx) else {
            return Err(SwalError::Unauthorized);
        };
        Ok((proposer, is_fallback))
    }
}
