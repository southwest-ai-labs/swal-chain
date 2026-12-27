use serde::{Deserialize, Serialize};

use crate::types::{
    AMM_HALF_FEE_BPS, AMM_TOTAL_FEE_BPS, AccountId, BPS_DENOM, BasisPoints, BlockHeight,
    DEFAULT_MAX_PRICE_IMPACT_BPS, MicroSwal, MicroUsdc, SwalError, checked_ceil_div_u128,
};

/// Direction for swaps on the internal `SWAL / USDC_BRIDGED` constant-product AMM.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwapDirection {
    SwalToUsdc,
    UsdcToSwal,
}

/// Result of a deterministic AMM swap execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapOutcome {
    pub amount_out: u128,
    pub fee_lp: u128,
    pub fee_burn_swal: MicroSwal,
    pub k_before: u128,
    pub k_after: u128,
    pub price_impact_bps: u64,
}

/// Queued bridged withdrawal when the external USDC/L2 liquidity bridge is degraded or offline.
/// Preserves local consensus liveness without reverting user state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBridgeSettlement {
    pub id: u64,
    pub account: AccountId,
    pub amount: MicroUsdc,
    pub destination_l2: String,
    pub queued_at_height: BlockHeight,
}

/// Deterministic constant-product AMM (`x * y = k`) in pure checked `u128` integer math.
///
/// - Pair: `SWAL / USDC_BRIDGED`.
/// - Fee: `0.30%` (30 bps): 50% stays in reserves for LPs, 50% in `$SWAL` is burned.
/// - Per-block price impact circuit breaker (`max_price_impact_bps`) mitigates flash-drain attacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmPool {
    pub reserve_swal: MicroSwal,
    pub reserve_usdc: MicroUsdc,
    pub max_price_impact_bps: BasisPoints,
    pub last_block_height: BlockHeight,
    pub block_start_reserve_swal: MicroSwal,
    pub block_start_reserve_usdc: MicroUsdc,
    pub bridge_online: bool,
}

impl AmmPool {
    pub fn new(reserve_swal: MicroSwal, reserve_usdc: MicroUsdc) -> Result<Self, SwalError> {
        let max_impact = BasisPoints::new(DEFAULT_MAX_PRICE_IMPACT_BPS)?;
        Ok(Self {
            reserve_swal,
            reserve_usdc,
            max_price_impact_bps: max_impact,
            last_block_height: BlockHeight::ZERO,
            block_start_reserve_swal: reserve_swal,
            block_start_reserve_usdc: reserve_usdc,
            bridge_online: true,
        })
    }

    pub fn invariant_k(&self) -> Result<u128, SwalError> {
        self.reserve_swal
            .get()
            .checked_mul(self.reserve_usdc.get())
            .ok_or(SwalError::ArithmeticOverflow)
    }

    fn refresh_block_anchor(&mut self, current_height: BlockHeight) {
        if current_height != self.last_block_height {
            self.last_block_height = current_height;
            self.block_start_reserve_swal = self.reserve_swal;
            self.block_start_reserve_usdc = self.reserve_usdc;
        }
    }

    /// Computes exact integer price impact (in bps) relative to the start-of-block spot ratio:
    /// `|P_after - P_start| / P_start * 10_000`
    /// where `P = reserve_usdc / reserve_swal`, evaluated via cross-multiplication with zero floats.
    fn check_price_impact(&self, new_swal: u128, new_usdc: u128) -> Result<u64, SwalError> {
        let start_swal = self.block_start_reserve_swal.get();
        let start_usdc = self.block_start_reserve_usdc.get();
        if start_swal == 0 || start_usdc == 0 {
            return Err(SwalError::EmptyPool);
        }

        let lhs = new_usdc
            .checked_mul(start_swal)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let rhs = start_usdc
            .checked_mul(new_swal)
            .ok_or(SwalError::ArithmeticOverflow)?;
        if rhs == 0 {
            return Err(SwalError::ArithmeticOverflow);
        }

        let diff = lhs.abs_diff(rhs);
        let impact_num = diff
            .checked_mul(BPS_DENOM)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let impact_u128 = impact_num
            .checked_div(rhs)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let impact_bps = u64::try_from(impact_u128).unwrap_or(u64::MAX);

        if impact_bps > self.max_price_impact_bps.get() {
            return Err(SwalError::PriceImpactCircuitBreaker {
                impact_bps,
                max_bps: self.max_price_impact_bps.get(),
            });
        }
        Ok(impact_bps)
    }

    /// Swaps `amount_in` micro-SWAL for `USDC_BRIDGED`.
    pub fn swap_swal_for_usdc(
        &mut self,
        amount_in: u128,
        min_usdc_out: u128,
        current_height: BlockHeight,
    ) -> Result<SwapOutcome, SwalError> {
        if amount_in == 0 {
            return Err(SwalError::ZeroAmount);
        }
        let r_swal = self.reserve_swal.get();
        let r_usdc = self.reserve_usdc.get();
        if r_swal == 0 || r_usdc == 0 {
            return Err(SwalError::EmptyPool);
        }

        self.refresh_block_anchor(current_height);
        let k_before = self.invariant_k()?;

        let fee_num = amount_in
            .checked_mul(AMM_TOTAL_FEE_BPS)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let total_fee = checked_ceil_div_u128(fee_num, BPS_DENOM)?;
        let fee_burn_raw = total_fee
            .checked_div(2)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let fee_lp = total_fee
            .checked_sub(fee_burn_raw)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let effective_in = amount_in
            .checked_sub(total_fee)
            .ok_or(SwalError::ArithmeticOverflow)?;
        if effective_in == 0 {
            return Err(SwalError::ZeroAmount);
        }

        let numerator = r_usdc
            .checked_mul(effective_in)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let denominator = r_swal
            .checked_add(effective_in)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let usdc_out = numerator
            .checked_div(denominator)
            .ok_or(SwalError::ArithmeticOverflow)?;

        if usdc_out == 0 || usdc_out >= r_usdc || usdc_out < min_usdc_out {
            return Err(SwalError::SlippageExceeded {
                out: usdc_out,
                min_out: min_usdc_out.max(1),
            });
        }

        let new_reserve_swal = r_swal
            .checked_add(effective_in)
            .and_then(|v| v.checked_add(fee_lp))
            .ok_or(SwalError::ArithmeticOverflow)?;
        let new_reserve_usdc = r_usdc
            .checked_sub(usdc_out)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let k_after = new_reserve_swal
            .checked_mul(new_reserve_usdc)
            .ok_or(SwalError::ArithmeticOverflow)?;

        if k_after < k_before {
            return Err(SwalError::InvariantViolation);
        }

        let price_impact_bps = self.check_price_impact(new_reserve_swal, new_reserve_usdc)?;

        self.reserve_swal = MicroSwal::new(new_reserve_swal);
        self.reserve_usdc = MicroUsdc::new(new_reserve_usdc);

        Ok(SwapOutcome {
            amount_out: usdc_out,
            fee_lp,
            fee_burn_swal: MicroSwal::new(fee_burn_raw),
            k_before,
            k_after,
            price_impact_bps,
        })
    }

    /// Swaps `amount_in` `USDC_BRIDGED` for `$SWAL`.
    pub fn swap_usdc_for_swal(
        &mut self,
        amount_in: u128,
        min_swal_out: u128,
        current_height: BlockHeight,
    ) -> Result<SwapOutcome, SwalError> {
        if amount_in == 0 {
            return Err(SwalError::ZeroAmount);
        }
        let r_swal = self.reserve_swal.get();
        let r_usdc = self.reserve_usdc.get();
        if r_swal == 0 || r_usdc == 0 {
            return Err(SwalError::EmptyPool);
        }

        self.refresh_block_anchor(current_height);
        let k_before = self.invariant_k()?;

        let fee_lp_num = amount_in
            .checked_mul(AMM_HALF_FEE_BPS)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let fee_lp_usdc = checked_ceil_div_u128(fee_lp_num, BPS_DENOM)?;
        let effective_in = amount_in
            .checked_sub(fee_lp_usdc)
            .ok_or(SwalError::ArithmeticOverflow)?;
        if effective_in == 0 {
            return Err(SwalError::ZeroAmount);
        }

        let numerator = r_swal
            .checked_mul(effective_in)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let denominator = r_usdc
            .checked_add(effective_in)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let gross_swal_out = numerator
            .checked_div(denominator)
            .ok_or(SwalError::ArithmeticOverflow)?;

        if gross_swal_out == 0 || gross_swal_out >= r_swal {
            return Err(SwalError::SlippageExceeded {
                out: 0,
                min_out: min_swal_out.max(1),
            });
        }

        let fee_burn_num = gross_swal_out
            .checked_mul(AMM_HALF_FEE_BPS)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let fee_burn_raw = checked_ceil_div_u128(fee_burn_num, BPS_DENOM)?;
        let net_swal_out = gross_swal_out
            .checked_sub(fee_burn_raw)
            .ok_or(SwalError::ArithmeticOverflow)?;

        if net_swal_out == 0 || net_swal_out < min_swal_out {
            return Err(SwalError::SlippageExceeded {
                out: net_swal_out,
                min_out: min_swal_out.max(1),
            });
        }

        let new_reserve_usdc = r_usdc
            .checked_add(amount_in)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let new_reserve_swal = r_swal
            .checked_sub(gross_swal_out)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let k_after = new_reserve_swal
            .checked_mul(new_reserve_usdc)
            .ok_or(SwalError::ArithmeticOverflow)?;

        if k_after < k_before {
            return Err(SwalError::InvariantViolation);
        }

        let price_impact_bps = self.check_price_impact(new_reserve_swal, new_reserve_usdc)?;

        self.reserve_swal = MicroSwal::new(new_reserve_swal);
        self.reserve_usdc = MicroUsdc::new(new_reserve_usdc);

        Ok(SwapOutcome {
            amount_out: net_swal_out,
            fee_lp: fee_lp_usdc,
            fee_burn_swal: MicroSwal::new(fee_burn_raw),
            k_before,
            k_after,
            price_impact_bps,
        })
    }
}
