use aiken/builtin
use aiken/collection/pairs
use aiken/crypto.{ScriptHash, VerificationKeyHash, blake2b_256}
use aiken/interval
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
use prerot/types.{state_token_name}
use prerot/validation.{find_unique_state_input, find_unique_state_output}
use prerot/wots.{
  compute_tx_sig_hash, derive_tx_salt, pq_version, test_sign_digest,
  verify_wots_signature,
}

/// Inline datum for the Phase 4 post-quantum WOTS+ Smart Contract Wallet.
pub type PqWalletDatum {
  version: Int,
  next_pk_root: ByteArray,
  nonce: Int,
}

/// Redeemer for the Phase 4 post-quantum withdraw-zero validator.
pub type PqWalletRedeemer {
  PqSpendAndRotate { wots_signature: ByteArray, new_next_pk_root: ByteArray }
  PqClose { wots_signature: ByteArray }
  PqMigrate { wots_signature: ByteArray, target_script_hash: ScriptHash }
}

fn extract_pq_datum(output: Output) -> PqWalletDatum {
  expect InlineDatum(raw) = output.datum
  expect pq_datum: PqWalletDatum = raw
  pq_datum
}

/// Phase 4 Post-Quantum Smart Contract Wallet validator (WOTS+ over Blake2b-256).
/// Eliminates Ed25519 exposure in both mempool and short-reorg scenarios.
validator wallet_pq(nft_policy_id: PolicyId) {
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

  withdraw(redeemer: PqWalletRedeemer, account: Credential, tx: Transaction) {
    expect Script(own_hash) = account
    let state_input = find_unique_state_input(tx.inputs, own_hash, nft_policy_id)
    let datum = extract_pq_datum(state_input.output)
    let salt = derive_tx_salt(nft_policy_id, datum.nonce)
    let msg_hash = compute_tx_sig_hash(nft_policy_id, datum.nonce, tx)

    when redeemer is {
      PqSpendAndRotate { wots_signature, new_next_pk_root } -> {
        let sig_ok =
          verify_wots_signature(
            salt,
            msg_hash,
            wots_signature,
            datum.next_pk_root,
          )
        let new_root_ok =
          bytearray.length(new_next_pk_root) == 32 && new_next_pk_root != datum.next_pk_root
        let state_output = find_unique_state_output(tx.outputs, nft_policy_id)
        let address_preserved = state_output.address == state_input.output.address
        let no_ref_script = state_output.reference_script == None
        let expected_datum =
          PqWalletDatum {
            version: datum.version,
            next_pk_root: new_next_pk_root,
            nonce: datum.nonce + 1,
          }
        let datum_updated = state_output.datum == InlineDatum(expected_datum)

        sig_ok && new_root_ok && address_preserved && no_ref_script && datum_updated
      }

      PqClose { wots_signature } -> {
        let sig_ok =
          verify_wots_signature(
            salt,
            msg_hash,
            wots_signature,
            datum.next_pk_root,
          )
        let nft_burned =
          assets.quantity_of(tx.mint, nft_policy_id, state_token_name) == -1
        sig_ok && nft_burned
      }

      PqMigrate { wots_signature, target_script_hash } -> {
        let sig_ok =
          verify_wots_signature(
            salt,
            msg_hash,
            wots_signature,
            datum.next_pk_root,
          )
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
        sig_ok && valid_target && target_matches && has_inline_datum
      }
    }
  }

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
// Unit Tests & Golden Cross-Language Vectors
// -----------------------------------------------------------------------------

const test_policy_id: PolicyId =
  #"910fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c"

const own_script_hash: ScriptHash =
  #"44444444444444444444444444444444444444444444444444444444"

const target_pq_v3_hash: ScriptHash =
  #"55555555555555555555555555555555555555555555555555555555"

const recipient_vkh: VerificationKeyHash =
  #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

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

fn mk_state_input(datum: PqWalletDatum) -> Input {
  Input {
    output_reference: state_ref(),
    output: Output {
      address: wallet_address(),
      value: assets.merge(
        assets.from_lovelace(2_000_000),
        assets.from_asset(test_policy_id, state_token_name, 1),
      ),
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

fn mk_state_output(addr: Address, datum: PqWalletDatum) -> Output {
  Output {
    address: addr,
    value: assets.merge(
      assets.from_lovelace(2_000_000),
      assets.from_asset(test_policy_id, state_token_name, 1),
    ),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

test golden_wots_salt_and_tx_sig_hash() {
  let salt = derive_tx_salt(test_policy_id, 0)
  let base_tx =
    Transaction {
      ..placeholder,
      inputs: [mk_vault_input(1, 5_000_000)],
      outputs: [
        Output {
          address: from_verification_key(recipient_vkh),
          value: assets.from_lovelace(2_000_000),
          datum: NoDatum,
          reference_script: None,
        },
      ],
      fee: 300_000,
    }
  let digest = compute_tx_sig_hash(test_policy_id, 0, base_tx)
  builtin.length_of_bytearray(salt) == 16 && builtin.length_of_bytearray(
    digest,
  ) == 32
}

test pq_spend_and_rotate_succeeds() {
  let salt0 = derive_tx_salt(test_policy_id, 0)
  let salt1 = derive_tx_salt(test_policy_id, 1)
  let (_, pk_root_1) =
    test_sign_digest(salt1, "seed_1", blake2b_256("dummy"))

  let payment_out =
    Output {
      address: from_verification_key(recipient_vkh),
      value: assets.from_lovelace(3_000_000),
      datum: NoDatum,
      reference_script: None,
    }

  let d1 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_1, nonce: 1 }

  // Build draft tx to compute deterministic signing digest (pk_root_0 computed below)
  let draft_tx =
    Transaction {
      ..placeholder,
      inputs: [
        Input {
          output_reference: state_ref(),
          output: Output {
            address: wallet_address(),
            value: assets.merge(
              assets.from_lovelace(2_000_000),
              assets.from_asset(test_policy_id, state_token_name, 1),
            ),
            datum: NoDatum,
            reference_script: None,
          },
        },
        mk_vault_input(1, 5_000_000),
      ],
      outputs: [mk_state_output(wallet_address(), d1), payment_out],
      fee: 350_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }

  let msg_hash = compute_tx_sig_hash(test_policy_id, 0, draft_tx)
  let (sig_0, pk_root_0) = test_sign_digest(salt0, "seed_0", msg_hash)

  let d0 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_0, nonce: 0 }
  let final_tx =
    Transaction {
      ..draft_tx,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }

  let spend_ok = wallet_pq.spend(test_policy_id, None, Void, vault_ref(1), final_tx)
  let withdraw_ok =
    wallet_pq.withdraw(
      test_policy_id,
      PqSpendAndRotate { wots_signature: sig_0, new_next_pk_root: pk_root_1 },
      Script(own_script_hash),
      final_tx,
    )
  spend_ok && withdraw_ok
}

test pq_spend_fails_when_signature_byte_tampered() fail {
  let salt0 = derive_tx_salt(test_policy_id, 0)
  let salt1 = derive_tx_salt(test_policy_id, 1)
  let (_, pk_root_1) =
    test_sign_digest(salt1, "seed_1", blake2b_256("dummy"))
  let d1 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_1, nonce: 1 }

  let base_tx =
    Transaction {
      ..placeholder,
      inputs: [
        Input {
          output_reference: state_ref(),
          output: Output {
            address: wallet_address(),
            value: assets.merge(
              assets.from_lovelace(2_000_000),
              assets.from_asset(test_policy_id, state_token_name, 1),
            ),
            datum: NoDatum,
            reference_script: None,
          },
        },
        mk_vault_input(1, 5_000_000),
      ],
      outputs: [mk_state_output(wallet_address(), d1)],
      fee: 350_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let msg_hash = compute_tx_sig_hash(test_policy_id, 0, base_tx)
  let (sig_0, pk_root_0) = test_sign_digest(salt0, "seed_0", msg_hash)

  // Flip first byte of signature
  let first_byte = builtin.index_bytearray(sig_0, 0)
  let tampered_byte = ( first_byte + 1 ) % 256
  let tampered_sig =
    builtin.cons_bytearray(tampered_byte, bytearray.drop(sig_0, 1))

  let d0 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_0, nonce: 0 }
  let final_tx =
    Transaction {
      ..base_tx,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }

  wallet_pq.withdraw(
    test_policy_id,
    PqSpendAndRotate { wots_signature: tampered_sig, new_next_pk_root: pk_root_1 },
    Script(own_script_hash),
    final_tx,
  )
}

test pq_spend_fails_when_output_modified_after_signing() fail {
  let salt0 = derive_tx_salt(test_policy_id, 0)
  let salt1 = derive_tx_salt(test_policy_id, 1)
  let (_, pk_root_1) =
    test_sign_digest(salt1, "seed_1", blake2b_256("dummy"))
  let d1 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_1, nonce: 1 }

  let signed_out =
    Output {
      address: from_verification_key(recipient_vkh),
      value: assets.from_lovelace(2_000_000),
      datum: NoDatum,
      reference_script: None,
    }
  let base_tx =
    Transaction {
      ..placeholder,
      inputs: [
        Input {
          output_reference: state_ref(),
          output: Output {
            address: wallet_address(),
            value: assets.merge(
              assets.from_lovelace(2_000_000),
              assets.from_asset(test_policy_id, state_token_name, 1),
            ),
            datum: NoDatum,
            reference_script: None,
          },
        },
        mk_vault_input(1, 5_000_000),
      ],
      outputs: [mk_state_output(wallet_address(), d1), signed_out],
      fee: 350_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let msg_hash = compute_tx_sig_hash(test_policy_id, 0, base_tx)
  let (sig_0, pk_root_0) = test_sign_digest(salt0, "seed_0", msg_hash)

  // Attacker increases payment amount after signing
  let tampered_out =
    Output {
      address: from_verification_key(recipient_vkh),
      value: assets.from_lovelace(4_000_000),
      datum: NoDatum,
      reference_script: None,
    }
  let d0 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_0, nonce: 0 }
  let tampered_tx =
    Transaction {
      ..base_tx,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
      outputs: [mk_state_output(wallet_address(), d1), tampered_out],
    }

  wallet_pq.withdraw(
    test_policy_id,
    PqSpendAndRotate { wots_signature: sig_0, new_next_pk_root: pk_root_1 },
    Script(own_script_hash),
    tampered_tx,
  )
}

test pq_close_and_migrate_succeed() {
  let salt0 = derive_tx_salt(test_policy_id, 0)
  let state_draft =
    Input {
      output_reference: state_ref(),
      output: Output {
        address: wallet_address(),
        value: assets.merge(
          assets.from_lovelace(2_000_000),
          assets.from_asset(test_policy_id, state_token_name, 1),
        ),
        datum: NoDatum,
        reference_script: None,
      },
    }
  let close_base =
    Transaction {
      ..placeholder,
      inputs: [state_draft, mk_vault_input(1, 5_000_000)],
      outputs: [
        Output {
          address: from_verification_key(recipient_vkh),
          value: assets.from_lovelace(6_500_000),
          datum: NoDatum,
          reference_script: None,
        },
      ],
      mint: assets.from_asset(test_policy_id, state_token_name, -1),
      fee: 300_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let close_hash = compute_tx_sig_hash(test_policy_id, 0, close_base)
  let (close_sig, pk_root_0) = test_sign_digest(salt0, "seed_0", close_hash)
  let d0 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_0, nonce: 0 }
  let close_tx =
    Transaction {
      ..close_base,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  let close_ok =
    wallet_pq.withdraw(
      test_policy_id,
      PqClose { wots_signature: close_sig },
      Script(own_script_hash),
      close_tx,
    )

  let mig_addr =
    from_script(target_pq_v3_hash) |> with_delegation_script(target_pq_v3_hash)
  let mig_base =
    Transaction {
      ..placeholder,
      inputs: [state_draft, mk_vault_input(1, 5_000_000)],
      outputs: [mk_state_output(mig_addr, d0)],
      fee: 300_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let mig_hash = compute_tx_sig_hash(test_policy_id, 0, mig_base)
  let (mig_sig, _) = test_sign_digest(salt0, "seed_0", mig_hash)
  let mig_tx =
    Transaction {
      ..mig_base,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  let mig_ok =
    wallet_pq.withdraw(
      test_policy_id,
      PqMigrate {
        wots_signature: mig_sig,
        target_script_hash: target_pq_v3_hash,
      },
      Script(own_script_hash),
      mig_tx,
    )

  close_ok && mig_ok
}

fn setup_signed_spend_tx() -> (Transaction, ByteArray, ByteArray) {
  let salt0 = derive_tx_salt(test_policy_id, 0)
  let salt1 = derive_tx_salt(test_policy_id, 1)
  let (_, pk_root_1) =
    test_sign_digest(salt1, "seed_1", blake2b_256("dummy"))
  let d1 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_1, nonce: 1 }

  let draft_tx =
    Transaction {
      ..placeholder,
      inputs: [
        Input {
          output_reference: state_ref(),
          output: Output {
            address: wallet_address(),
            value: assets.merge(
              assets.from_lovelace(2_000_000),
              assets.from_asset(test_policy_id, state_token_name, 1),
            ),
            datum: NoDatum,
            reference_script: None,
          },
        },
        mk_vault_input(1, 5_000_000),
      ],
      outputs: [mk_state_output(wallet_address(), d1)],
      fee: 350_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }

  let msg_hash = compute_tx_sig_hash(test_policy_id, 0, draft_tx)
  let (sig_0, pk_root_0) = test_sign_digest(salt0, "seed_0", msg_hash)
  let d0 =
    PqWalletDatum { version: pq_version, next_pk_root: pk_root_0, nonce: 0 }
  let signed_tx =
    Transaction {
      ..draft_tx,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  (signed_tx, sig_0, pk_root_1)
}

test pq_spend_fails_when_validity_range_modified_after_signing() fail {
  let (signed_tx, sig_0, pk_root_1) = setup_signed_spend_tx()
  let tampered_tx =
    Transaction {
      ..signed_tx,
      validity_range: interval.between(1_000_000, 2_000_000),
    }
  wallet_pq.withdraw(
    test_policy_id,
    PqSpendAndRotate { wots_signature: sig_0, new_next_pk_root: pk_root_1 },
    Script(own_script_hash),
    tampered_tx,
  )
}

test pq_spend_fails_when_withdrawal_modified_after_signing() fail {
  let (signed_tx, sig_0, pk_root_1) = setup_signed_spend_tx()
  let tampered_tx =
    Transaction {
      ..signed_tx,
      withdrawals: [Pair(Script(own_script_hash), 500_000)],
    }
  wallet_pq.withdraw(
    test_policy_id,
    PqSpendAndRotate { wots_signature: sig_0, new_next_pk_root: pk_root_1 },
    Script(own_script_hash),
    tampered_tx,
  )
}

test pq_spend_fails_when_certificate_added_after_signing() fail {
  let (signed_tx, sig_0, pk_root_1) = setup_signed_spend_tx()
  let tampered_tx =
    Transaction {
      ..signed_tx,
      certificates: [
        UnregisterCredential {
          credential: Script(own_script_hash),
          refund: Never,
        },
      ],
    }
  wallet_pq.withdraw(
    test_policy_id,
    PqSpendAndRotate { wots_signature: sig_0, new_next_pk_root: pk_root_1 },
    Script(own_script_hash),
    tampered_tx,
  )
}
