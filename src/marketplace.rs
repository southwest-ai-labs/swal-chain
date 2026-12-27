use serde::{Deserialize, Serialize};

use crate::types::{AccountId, BPS_DENOM, BlockHeight, Hash32, MicroSwal, SwalError};

/// Creator revenue share on sovereign dataset sales: 9,000 bps = 90.00%.
pub const MARKETPLACE_CREATOR_BPS: u128 = 9_000;
/// Deflationary burn share on sovereign dataset sales: 800 bps = 8.00%.
pub const MARKETPLACE_BURN_BPS: u128 = 800;
/// IncentivePool replenishment share on sovereign dataset sales: 200 bps = 2.00%.
pub const MARKETPLACE_POOL_BPS: u128 = 200;
/// Maximum allowed length for `resource_kind` metadata string (bytes).
pub const MAX_RESOURCE_KIND_LEN: usize = 64;

/// On-chain metadata listing for a sovereign dataset hosted off-chain in a `Xavier` sandbox.
/// Zero private data, vectors, photos, or payloads are ever stored on-chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetListing {
    pub dataset_id: Hash32,
    pub creator: AccountId,
    pub content_hash: Hash32,
    pub price_swal: MicroSwal,
    pub resource_kind: String,
    pub listed_at_height: BlockHeight,
}

/// On-chain cryptographic proof of purchase that a data host verifies
/// via `GET /v1/marketplace/access/{dataset_id}/{buyer}` before releasing decryption keys
/// or sandbox access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessReceipt {
    pub dataset_id: Hash32,
    pub buyer: AccountId,
    pub purchased_at_height: BlockHeight,
    pub price_paid_swal: MicroSwal,
    pub content_hash: Hash32,
}

/// Deterministic integer revenue split for a dataset purchase.
/// Invariant: `creator_amount + burned_amount + pool_amount == price_swal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaleSplit {
    pub creator_amount: MicroSwal,
    pub burned_amount: MicroSwal,
    pub pool_amount: MicroSwal,
}

/// Validates `resource_kind` metadata (e.g. `"context"`, `"embeddings"`, `"photos"`, `"video"`, `"text"`).
pub fn validate_resource_kind(kind: &str) -> Result<(), SwalError> {
    let trimmed = kind.trim();
    if trimmed.is_empty() {
        return Err(SwalError::InvalidResourceKind {
            reason: "resource_kind cannot be empty".into(),
        });
    }
    if kind.len() > MAX_RESOURCE_KIND_LEN {
        return Err(SwalError::InvalidResourceKind {
            reason: format!(
                "resource_kind exceeds maximum length of {MAX_RESOURCE_KIND_LEN} bytes"
            ),
        });
    }
    Ok(())
}

/// Computes the exact checked integer 90% creator / 8% burn / 2% IncentivePool split.
/// Any sub-basis-point integer division remainder stays with the creator so that
/// `creator_amount + burned_amount + pool_amount == price_swal` holds with zero supply drift.
pub fn compute_sale_split(price_swal: MicroSwal) -> Result<SaleSplit, SwalError> {
    let price = price_swal.get();
    if price == 0 {
        return Err(SwalError::ZeroAmount);
    }

    let burned = price
        .checked_mul(MARKETPLACE_BURN_BPS)
        .ok_or(SwalError::ArithmeticOverflow)?
        .checked_div(BPS_DENOM)
        .ok_or(SwalError::ArithmeticOverflow)?;

    let pool = price
        .checked_mul(MARKETPLACE_POOL_BPS)
        .ok_or(SwalError::ArithmeticOverflow)?
        .checked_div(BPS_DENOM)
        .ok_or(SwalError::ArithmeticOverflow)?;

    let creator = price
        .checked_sub(burned)
        .ok_or(SwalError::ArithmeticOverflow)?
        .checked_sub(pool)
        .ok_or(SwalError::ArithmeticOverflow)?;

    Ok(SaleSplit {
        creator_amount: MicroSwal::new(creator),
        burned_amount: MicroSwal::new(burned),
        pool_amount: MicroSwal::new(pool),
    })
}
