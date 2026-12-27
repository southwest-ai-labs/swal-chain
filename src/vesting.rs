use serde::{Deserialize, Serialize};

use crate::types::{BlockHeight, MicroSwal, SwalError};

/// Verifiable on-chain record of an amount spent from a vested balance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VestingWithdrawal {
    pub height: BlockHeight,
    pub amount: MicroSwal,
}

/// Native vesting lock attached to an account (e.g., team or treasury).
///
/// Replaces any unused `claimed` counter with a verifiable `withdrawals` audit trail
/// while mathematically preventing movement of locked tokens before `cliff_height`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VestingSchedule {
    pub total: MicroSwal,
    pub cliff_height: BlockHeight,
    pub end_height: BlockHeight,
    pub withdrawals: Vec<VestingWithdrawal>,
}

impl VestingSchedule {
    pub fn new(
        total: MicroSwal,
        cliff_height: BlockHeight,
        end_height: BlockHeight,
    ) -> Result<Self, SwalError> {
        let schedule = Self {
            total,
            cliff_height,
            end_height,
            withdrawals: Vec::new(),
        };
        schedule.validate()?;
        Ok(schedule)
    }

    pub fn validate(&self) -> Result<(), SwalError> {
        if self.end_height.get() == 0 || self.cliff_height > self.end_height {
            return Err(SwalError::InvalidVestingSchedule {
                cliff_height: self.cliff_height.get(),
                end_height: self.end_height.get(),
            });
        }
        let withdrawn = self.total_withdrawn()?;
        if withdrawn > self.total {
            return Err(SwalError::InvalidVestingSchedule {
                cliff_height: self.cliff_height.get(),
                end_height: self.end_height.get(),
            });
        }
        Ok(())
    }

    /// Sums all recorded withdrawals using checked `u128` arithmetic.
    pub fn total_withdrawn(&self) -> Result<MicroSwal, SwalError> {
        let mut acc = MicroSwal::ZERO;
        for w in &self.withdrawals {
            acc = acc.checked_add(w.amount)?;
        }
        Ok(acc)
    }

    /// Computes total vested micro-SWAL at `current_height` using exact overflow-free `u128` math.
    ///
    /// - Before `cliff_height`: `0` unlocked.
    /// - At or after `end_height`: `total` unlocked.
    /// - Between `cliff_height` and `end_height`: linear `floor(total * current_height / end_height)`.
    pub fn vested_amount(&self, current_height: BlockHeight) -> Result<MicroSwal, SwalError> {
        if current_height < self.cliff_height {
            return Ok(MicroSwal::ZERO);
        }
        if current_height >= self.end_height {
            return Ok(self.total);
        }
        let end = u128::from(self.end_height.get());
        let h = u128::from(current_height.get());
        let total = self.total.get();

        // Exact decomposition: total = q * end + r, with r < end <= u64::MAX and h < end <= u64::MAX.
        let q = total
            .checked_div(end)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let r = total
            .checked_rem(end)
            .ok_or(SwalError::ArithmeticOverflow)?;
        let qh = q.checked_mul(h).ok_or(SwalError::ArithmeticOverflow)?;
        let rh = r.checked_mul(h).ok_or(SwalError::ArithmeticOverflow)?;
        let rem_part = rh.checked_div(end).ok_or(SwalError::ArithmeticOverflow)?;
        let vested = qh
            .checked_add(rem_part)
            .ok_or(SwalError::ArithmeticOverflow)?;
        Ok(MicroSwal::new(vested))
    }

    /// Amount still locked (unvested) at `current_height`.
    pub fn locked_amount(&self, current_height: BlockHeight) -> Result<MicroSwal, SwalError> {
        let vested = self.vested_amount(current_height)?;
        Ok(self.total.saturating_sub(vested))
    }

    /// Records a verified withdrawal against vested funds.
    pub fn record_withdrawal(
        &mut self,
        height: BlockHeight,
        amount: MicroSwal,
    ) -> Result<(), SwalError> {
        if amount == MicroSwal::ZERO {
            return Ok(());
        }
        let vested = self.vested_amount(height)?;
        let already = self.total_withdrawn()?;
        let next_total = already.checked_add(amount)?;
        if next_total > vested {
            let spendable = vested.saturating_sub(already);
            let locked = self.locked_amount(height)?;
            return Err(SwalError::VestingLocked {
                needed: amount.get(),
                spendable: spendable.get(),
                locked: locked.get(),
            });
        }
        self.withdrawals.push(VestingWithdrawal { height, amount });
        Ok(())
    }
}
