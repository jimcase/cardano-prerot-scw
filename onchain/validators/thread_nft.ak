use aiken/collection/dict
use aiken/collection/list
use cardano/assets.{PolicyId}
use cardano/transaction.{
  Input, NoDatum, Output, OutputReference, Transaction, placeholder,
}
use cardano/address.{from_verification_key}
use prerot/types.{BurnState, MintState, ThreadNftRedeemer, state_token_name}

/// One-shot minting policy for the wallet's singleton Thread NFT.
/// Guarantees at most 1 `(policy_id, "SCW_STATE")` token can ever exist.
validator thread_nft(utxo_ref: OutputReference) {
  mint(redeemer: ThreadNftRedeemer, policy_id: PolicyId, tx: Transaction) {
    expect [Pair(asset_name, quantity)] =
      tx.mint
        |> assets.tokens(policy_id)
        |> dict.to_pairs()

    let name_ok = asset_name == state_token_name

    when redeemer is {
      MintState -> {
        let is_utxo_spent =
          list.any(tx.inputs, fn(input) { input.output_reference == utxo_ref })
        name_ok && quantity == 1 && is_utxo_spent
      }
      BurnState -> name_ok && quantity == -1
    }
  }

  else(_) {
    fail
  }
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

const test_policy_id: PolicyId =
  #"11111111111111111111111111111111111111111111111111111111"

const seed_ref: OutputReference =
  OutputReference {
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: 0,
  }

const other_ref: OutputReference =
  OutputReference {
    transaction_id: #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    output_index: 1,
  }

fn mk_input(oref: OutputReference) -> Input {
  Input {
    output_reference: oref,
    output: Output {
      address: from_verification_key(
        #"00000000000000000000000000000000000000000000000000000000",
      ),
      value: assets.from_lovelace(2_000_000),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

test mint_succeeds_when_seed_utxo_spent() {
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_input(seed_ref)],
      mint: assets.from_asset(test_policy_id, state_token_name, 1),
    }
  thread_nft.mint(seed_ref, MintState, test_policy_id, tx)
}

test mint_fails_when_seed_utxo_missing() fail {
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_input(other_ref)],
      mint: assets.from_asset(test_policy_id, state_token_name, 1),
    }
  thread_nft.mint(seed_ref, MintState, test_policy_id, tx)
}

test mint_fails_when_quantity_gt_1() fail {
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_input(seed_ref)],
      mint: assets.from_asset(test_policy_id, state_token_name, 2),
    }
  thread_nft.mint(seed_ref, MintState, test_policy_id, tx)
}

test mint_fails_with_wrong_asset_name() fail {
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_input(seed_ref)],
      mint: assets.from_asset(test_policy_id, "WRONG_NAME", 1),
    }
  thread_nft.mint(seed_ref, MintState, test_policy_id, tx)
}

test mint_fails_with_extra_token_under_same_policy() fail {
  let combined =
    assets.merge(
      assets.from_asset(test_policy_id, state_token_name, 1),
      assets.from_asset(test_policy_id, "EXTRA", 1),
    )
  let tx =
    Transaction { ..placeholder, inputs: [mk_input(seed_ref)], mint: combined }
  thread_nft.mint(seed_ref, MintState, test_policy_id, tx)
}

test burn_succeeds_when_quantity_minus_1() {
  let tx =
    Transaction {
      ..placeholder,
      mint: assets.from_asset(test_policy_id, state_token_name, -1),
    }
  thread_nft.mint(seed_ref, BurnState, test_policy_id, tx)
}

test burn_fails_when_quantity_is_minus_2() fail {
  let tx =
    Transaction {
      ..placeholder,
      mint: assets.from_asset(test_policy_id, state_token_name, -2),
    }
  thread_nft.mint(seed_ref, BurnState, test_policy_id, tx)
}
