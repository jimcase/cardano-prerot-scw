use aiken/collection/pairs
use aiken/crypto.{ScriptHash, VerificationKeyHash, blake2b_256}
use aiken/primitive/bytearray
use cardano/address.{
  Address, Credential, Script, from_script, from_verification_key,
  with_delegation_script,
}
use cardano/assets.{PolicyId}
use cardano/certificate.{
  Certificate, DelegateCredential, RegisterCredential, UnregisterCredential,
}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction, find_input,
  placeholder,
}
use prerot/types.{
  Close, Migrate, SpendAndRotate, WalletDatum, WalletRedeemer, current_version,
  state_token_name,
}
use prerot/validation.{
  extract_wallet_datum, find_unique_state_input, find_unique_state_output,
  verify_key_auth, verify_rotation,
}

/// Multi-purpose Plutus V3 Smart Contract Wallet validator with hash-committed
/// key pre-rotation and withdraw-zero batching.
validator wallet(nft_policy_id: PolicyId) {
  /// Spend handler for both the State UTxO (with InlineDatum) and any Vault UTxO
  /// (with NoDatum or arbitrary third-party datum). Delegates all verification
  /// to the staking `withdraw` handler via the withdraw-zero pattern.
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(own_input) = find_input(tx.inputs, own_ref)
    expect Script(own_hash) = own_input.output.address.payment_credential
    pairs.has_key(tx.withdrawals, Script(own_hash))
  }

  /// Withdraw-zero handler: runs once per transaction regardless of how many
  /// Vault UTxOs are spent. Authenticates via `revealed_vkh` + signature and
  /// enforces strict Thread NFT state transitions.
  withdraw(redeemer: WalletRedeemer, account: Credential, tx: Transaction) {
    expect Script(own_hash) = account
    let state_input = find_unique_state_input(tx.inputs, own_hash, nft_policy_id)
    let datum = extract_wallet_datum(state_input.output)

    when redeemer is {
      SpendAndRotate { revealed_vkh, new_next_key_digest } -> {
        let auth_ok =
          verify_rotation(datum, revealed_vkh, new_next_key_digest, tx)
        let state_output = find_unique_state_output(tx.outputs, nft_policy_id)
        let address_preserved = state_output.address == state_input.output.address
        let no_ref_script = state_output.reference_script == None
        let expected_datum =
          WalletDatum {
            version: datum.version,
            next_key_digest: new_next_key_digest,
            nonce: datum.nonce + 1,
          }
        let datum_updated = state_output.datum == InlineDatum(expected_datum)

        auth_ok && address_preserved && no_ref_script && datum_updated
      }

      Close { revealed_vkh } -> {
        let auth_ok = verify_key_auth(datum, revealed_vkh, tx)
        let nft_burned =
          assets.quantity_of(tx.mint, nft_policy_id, state_token_name) == -1
        auth_ok && nft_burned
      }

      Migrate { revealed_vkh, target_script_hash } -> {
        let auth_ok = verify_key_auth(datum, revealed_vkh, tx)
        let valid_target =
          bytearray.length(target_script_hash) == 28 && target_script_hash != own_hash
        let migrated_output =
          find_unique_state_output(tx.outputs, nft_policy_id)
        let target_matches =
          migrated_output.address.payment_credential == Script(
            target_script_hash,
          )
        let has_inline_datum =
          when migrated_output.datum is {
            InlineDatum(_) -> True
            _ -> False
          }
        auth_ok && valid_target && target_matches && has_inline_datum
      }
    }
  }

  /// Publish handler for the wallet's stake credential.
  /// Registration is permissionless (needed during `initWallet`); deregistration
  /// and delegation require `withdraw` authorization in the same transaction.
  publish(_redeemer: Data, cert: Certificate, tx: Transaction) {
    when cert is {
      RegisterCredential { .. } -> True
      UnregisterCredential { credential, .. } ->
        pairs.has_key(tx.withdrawals, credential)
      DelegateCredential { credential, .. } ->
        pairs.has_key(tx.withdrawals, credential)
      _ -> False
    }
  }

  else(_) {
    fail
  }
}

// -----------------------------------------------------------------------------
// Unit Tests (Valid Flows, Batch Vault Spending, Attack Vectors, Golden Hash)
// -----------------------------------------------------------------------------

const test_policy_id: PolicyId =
  #"11111111111111111111111111111111111111111111111111111111"

const own_script_hash: ScriptHash =
  #"22222222222222222222222222222222222222222222222222222222"

const other_script_hash: ScriptHash =
  #"33333333333333333333333333333333333333333333333333333333"

const vkh_0: VerificationKeyHash =
  #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const vkh_1: VerificationKeyHash =
  #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const vkh_attacker: VerificationKeyHash =
  #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

const recipient_vkh: VerificationKeyHash =
  #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

fn digest_0() -> ByteArray {
  blake2b_256(vkh_0)
}

fn digest_1() -> ByteArray {
  blake2b_256(vkh_1)
}

fn wallet_address() -> Address {
  from_script(own_script_hash) |> with_delegation_script(own_script_hash)
}

fn state_ref() -> OutputReference {
  OutputReference {
    transaction_id: #"0101010101010101010101010101010101010101010101010101010101010101",
    output_index: 0,
  }
}

fn vault_ref(idx: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"0202020202020202020202020202020202020202020202020202020202020202",
    output_index: idx,
  }
}

fn mk_state_input(datum: WalletDatum) -> Input {
  let state_val =
    assets.merge(
      assets.from_lovelace(2_000_000),
      assets.from_asset(test_policy_id, state_token_name, 1),
    )
  Input {
    output_reference: state_ref(),
    output: Output {
      address: wallet_address(),
      value: state_val,
      datum: InlineDatum(datum),
      reference_script: None,
    },
  }
}

fn mk_vault_input(idx: Int, lovelace: Int) -> Input {
  Input {
    output_reference: vault_ref(idx),
    output: Output {
      address: wallet_address(),
      value: assets.from_lovelace(lovelace),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

fn mk_state_output(addr: Address, datum: WalletDatum) -> Output {
  let state_val =
    assets.merge(
      assets.from_lovelace(2_000_000),
      assets.from_asset(test_policy_id, state_token_name, 1),
    )
  Output {
    address: addr,
    value: state_val,
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

// Golden vector test to cross-verify blake2b_256(28-byte VKH) against TypeScript SDK
test golden_blake2b_256_vector() {
  let input_vkh =
    #"00112233445566778899aabbccddeeff00112233445566778899aabb"
  let expected_digest =
    #"b02675e6b153e3c377cd9768b5246e1af2ffa4ac2ec8434f5ed38784eb2ae77f"
  blake2b_256(input_vkh) == expected_digest
}

test spend_state_and_datumless_vault_succeeds_with_withdraw_zero() {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let state_in = mk_state_input(d0)
  let vault_in = mk_vault_input(1, 5_000_000)
  let tx =
    Transaction {
      ..placeholder,
      inputs: [state_in, vault_in],
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let state_ok =
    wallet.spend(test_policy_id, None, Void, state_ref(), tx)
  let vault_ok =
    wallet.spend(test_policy_id, None, Void, vault_ref(1), tx)
  state_ok && vault_ok
}

test spend_fails_without_withdraw_zero() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
      withdrawals: [],
    }
  wallet.spend(test_policy_id, None, Void, vault_ref(1), tx)
}

test spend_and_rotate_only_succeeds() {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_batch_three_vault_utxos_succeeds() {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let token_vault =
    Input {
      output_reference: vault_ref(3),
      output: Output {
        address: wallet_address(),
        value: assets.merge(
          assets.from_lovelace(3_000_000),
          assets.from_asset(other_script_hash, "USDC", 1_000),
        ),
        datum: NoDatum,
        reference_script: None,
      },
    }
  let payment_out =
    Output {
      address: from_verification_key(recipient_vkh),
      value: assets.from_lovelace(10_000_000),
      datum: NoDatum,
      reference_script: None,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [
        mk_state_input(d0),
        mk_vault_input(1, 5_000_000),
        mk_vault_input(2, 5_000_000),
        token_vault,
      ],
      outputs: [mk_state_output(wallet_address(), d1), payment_out],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  let s0 = wallet.spend(test_policy_id, None, Void, state_ref(), tx)
  let s1 = wallet.spend(test_policy_id, None, Void, vault_ref(1), tx)
  let s2 = wallet.spend(test_policy_id, None, Void, vault_ref(2), tx)
  let s3 = wallet.spend(test_policy_id, None, Void, vault_ref(3), tx)
  let w =
    wallet.withdraw(
      test_policy_id,
      SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
      Script(own_script_hash),
      tx,
    )
  s0 && s1 && s2 && s3 && w
}

test spend_and_rotate_fails_on_wrong_vkh_hash() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_attacker],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate {
      revealed_vkh: vkh_attacker,
      new_next_key_digest: digest_1(),
    },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_when_signature_missing() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_when_digest_reused() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d_reused =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 1,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), d_reused)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_0() },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_on_invalid_new_digest_length() fail {
  let short_digest = #"aabbccdd"
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: short_digest,
      nonce: 1,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: short_digest },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_when_thread_nft_diverted_payment() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let attacker_addr = from_verification_key(vkh_attacker)
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(attacker_addr, d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_when_thread_nft_diverted_stake() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let wrong_stake_addr = from_script(own_script_hash)
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wrong_stake_addr, d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_when_nonce_not_incremented() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let bad_nonce =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 2,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), bad_nonce)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_when_version_altered() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let bad_ver =
    WalletDatum { version: 99, next_key_digest: digest_1(), nonce: 1 }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), bad_ver)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
    Script(own_script_hash),
    tx,
  )
}

test spend_and_rotate_fails_without_state_input() fail {
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_vault_input(1, 5_000_000)],
      outputs: [mk_state_output(wallet_address(), d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    SpendAndRotate { revealed_vkh: vkh_0, new_next_key_digest: digest_1() },
    Script(own_script_hash),
    tx,
  )
}

test close_succeeds_when_nft_burned() {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0), mk_vault_input(1, 10_000_000)],
      outputs: [
        Output {
          address: from_verification_key(recipient_vkh),
          value: assets.from_lovelace(11_500_000),
          datum: NoDatum,
          reference_script: None,
        },
      ],
      mint: assets.from_asset(test_policy_id, state_token_name, -1),
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    Close { revealed_vkh: vkh_0 },
    Script(own_script_hash),
    tx,
  )
}

test close_fails_without_burning_nft() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    Close { revealed_vkh: vkh_0 },
    Script(own_script_hash),
    tx,
  )
}

test migrate_succeeds_to_new_script_hash() {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let pq_datum =
    WalletDatum { version: 2, next_key_digest: digest_1(), nonce: 0 }
  let target_addr =
    from_script(other_script_hash) |> with_delegation_script(other_script_hash)
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(target_addr, pq_datum)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    Migrate { revealed_vkh: vkh_0, target_script_hash: other_script_hash },
    Script(own_script_hash),
    tx,
  )
}

test migrate_fails_when_target_is_self() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let d1 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_1(),
      nonce: 1,
    }
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [mk_state_output(wallet_address(), d1)],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    Migrate { revealed_vkh: vkh_0, target_script_hash: own_script_hash },
    Script(own_script_hash),
    tx,
  )
}

test migrate_fails_without_inline_datum() fail {
  let d0 =
    WalletDatum {
      version: current_version,
      next_key_digest: digest_0(),
      nonce: 0,
    }
  let target_addr = from_script(other_script_hash)
  let state_val =
    assets.merge(
      assets.from_lovelace(2_000_000),
      assets.from_asset(test_policy_id, state_token_name, 1),
    )
  let tx =
    Transaction {
      ..placeholder,
      inputs: [mk_state_input(d0)],
      outputs: [
        Output {
          address: target_addr,
          value: state_val,
          datum: NoDatum,
          reference_script: None,
        },
      ],
      withdrawals: [Pair(Script(own_script_hash), 0)],
      extra_signatories: [vkh_0],
    }
  wallet.withdraw(
    test_policy_id,
    Migrate { revealed_vkh: vkh_0, target_script_hash: other_script_hash },
    Script(own_script_hash),
    tx,
  )
}

test publish_register_succeeds() {
  let cert =
    RegisterCredential { credential: Script(own_script_hash), deposit: Never }
  wallet.publish(test_policy_id, Void, cert, placeholder)
}

test publish_unregister_succeeds_with_withdrawal() {
  let cert =
    UnregisterCredential { credential: Script(own_script_hash), refund: Never }
  let tx =
    Transaction {
      ..placeholder,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  wallet.publish(test_policy_id, Void, cert, tx)
}

test publish_unregister_fails_without_withdrawal() fail {
  let cert =
    UnregisterCredential { credential: Script(own_script_hash), refund: Never }
  wallet.publish(test_policy_id, Void, cert, placeholder)
}
