//! Marketplace guards exercised through signed blocks.

use ed25519_dalek::SigningKey;
use swal_chain::*;

const CHAIN: ChainId = ChainId::new(202604);
const AUTHORITY: u8 = 1;
const CREATOR: u8 = 20;
const BUYER: u8 = 21;
const COPIER: u8 = 22;

fn key(seed: u8) -> (SigningKey, AccountId) {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let id = AccountId(signing.verifying_key().to_bytes());
    (signing, id)
}

fn chain() -> SwalChain {
    let authority = key(AUTHORITY);
    let accounts = [CREATOR, BUYER, COPIER]
        .map(|seed| GenesisAccount {
            account_id: key(seed).1,
            swal_balance: MicroSwal::new(1_000 * SWAL_UNIT),
            usdc_balance: MicroUsdc::ZERO,
            karma: BasisPoints::ZERO,
            is_verified_operator: false,
            vesting: None,
        })
        .to_vec();
    let pool = AmmPool::new(
        MicroSwal::new(1_000 * SWAL_UNIT),
        MicroUsdc::new(1_000 * SWAL_UNIT),
    )
    .unwrap();
    SwalChain::new_genesis(
        CHAIN,
        AuthoritySet::new(vec![authority.1], 1).unwrap(),
        &authority.0,
        1_000,
        accounts,
        pool,
    )
    .unwrap()
}

fn run(
    chain: &mut SwalChain,
    time: u64,
    seed: u8,
    nonce: u64,
    payload: TxPayload,
) -> Result<(), SwalError> {
    let tx = UnverifiedTx::sign_ed25519(CHAIN, &key(seed).0, Nonce::new(nonce), payload);
    chain
        .produce_block(&key(AUTHORITY).0, 1_000 + time, vec![tx])
        .map(|_| ())
}

fn list(id: u8, content: u8) -> TxPayload {
    TxPayload::ListDataset {
        dataset_id: Hash32([id; 32]),
        content_hash: Hash32([content; 32]),
        price_swal: MicroSwal::new(100 * SWAL_UNIT),
        resource_kind: "text".into(),
    }
}

fn buy(id: u8) -> TxPayload {
    TxPayload::BuyDatasetAccess {
        dataset_id: Hash32([id; 32]),
    }
}

#[test]
fn self_purchase_is_refused() {
    let mut chain = chain();
    run(&mut chain, 1, CREATOR, 0, list(1, 1)).unwrap();
    let root = chain.state.compute_state_root();

    assert_eq!(
        run(&mut chain, 2, CREATOR, 1, buy(1)),
        Err(SwalError::SelfPurchase)
    );

    // A refused purchase burns nothing, pays nobody and leaves no receipt.
    assert_eq!(chain.state.compute_state_root(), root);
    assert_eq!(chain.state.total_burned, MicroSwal::ZERO);
    run(&mut chain, 3, BUYER, 0, buy(1)).unwrap();
}

#[test]
fn content_listed_by_another_creator_is_refused() {
    let mut chain = chain();
    run(&mut chain, 1, CREATOR, 0, list(1, 7)).unwrap();

    assert_eq!(
        run(&mut chain, 2, COPIER, 0, list(2, 7)),
        Err(SwalError::DatasetContentAlreadyListed)
    );
    assert_eq!(chain.state.datasets.len(), 1);

    run(&mut chain, 3, COPIER, 0, list(2, 8)).unwrap();
}

#[test]
fn creator_can_list_its_own_content_again() {
    let mut chain = chain();
    run(&mut chain, 1, CREATOR, 0, list(1, 7)).unwrap();
    run(&mut chain, 2, CREATOR, 1, list(2, 7)).unwrap();
    assert_eq!(chain.state.datasets.len(), 2);
}
