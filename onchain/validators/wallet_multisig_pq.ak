use aiken/collection/list
use aiken/collection/pairs
use aiken/crypto.{ScriptHash, VerificationKeyHash, blake2b_256}
use aiken/primitive/bytearray
use cardano/address.{
  Address, Credential, Script, from_script, from_verification_key,
  with_delegation_script,
}
use cardano/assets.{PolicyId}
use cardano/certificate.{
  AlwaysAbstain, Certificate, DelegateBoth, DelegateCredential,
  RegisterCredential, UnregisterCredential,
}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction, find_input,
  placeholder,
}
use prerot/types.{state_token_name}
use prerot/validation.{find_unique_state_input, find_unique_state_output}
use prerot/wots.{
  compute_tx_sig_hash, derive_multisig_signer_salt, multisig_pq_version,
  test_sign_digest, verify_wots_signature,
}

/// Per-cosigner post-quantum state preserved independently so any cosigner can
/// sit out a transaction and recover from zero state using their own seed.
pub type CosignerState {
  pk_root: ByteArray,
  signer_nonce: Int,
}

/// Inline datum for the on-chain M-of-N Post-Quantum Multisig Smart Contract Wallet.
pub type MultisigDatum {
  version: Int,
  threshold: Int,
  cosigners: List<CosignerState>,
  tx_nonce: Int,
}

/// Signed approval provided by a participating cosigner in `withdraw` redeemer.
pub type CosignerApproval {
  signer_index: Int,
  signature: ByteArray,
  next_pk_root: ByteArray,
}

/// Redeemer for the M-of-N Post-Quantum Multisig validator.
pub type MultisigRedeemer {
  MultisigSpendAndRotate { approvals: List<CosignerApproval> }
  MultisigClose { approvals: List<CosignerApproval> }
  MultisigMigrate {
    approvals: List<CosignerApproval>,
    target_script_hash: ScriptHash,
  }
}

fn extract_multisig_datum(output: Output) -> MultisigDatum {
  expect InlineDatum(raw) = output.datum
  expect datum: MultisigDatum = raw
  datum
}

/// Single-pass O(N) linear walker enforcing:
/// 1) strictly increasing `prev_index < approval.signer_index` (no duplicates, no out-of-order/unmatched approvals),
/// 2) WOTS+ verification under isolated `derive_multisig_signer_salt(nft_policy_id, idx, signer_nonce)`,
/// 3) selective key rotation for participating cosigners & bit-identical state for absent cosigners.
fn walk_cosigners(
  nft_policy_id: PolicyId,
  msg_hash: ByteArray,
  cosigners: List<CosignerState>,
  approvals: List<CosignerApproval>,
  require_next_pk: Bool,
  idx: Int,
  prev_idx: Int,
  approved_count: Int,
  acc_next_rev: List<CosignerState>,
) -> (List<CosignerState>, Int) {
  when cosigners is {
    [] -> {
      expect [] = approvals
      (list.reverse(acc_next_rev), approved_count)
    }
    [cur, ..rest_cosigners] ->
      when approvals is {
        [] ->
          walk_cosigners(
            nft_policy_id,
            msg_hash,
            rest_cosigners,
            [],
            require_next_pk,
            idx + 1,
            prev_idx,
            approved_count,
            [cur, ..acc_next_rev],
          )
        [app, ..rest_approvals] -> {
          expect app.signer_index > prev_idx
          if app.signer_index == idx {
            let salt =
              derive_multisig_signer_salt(nft_policy_id, idx, cur.signer_nonce)
            expect
              verify_wots_signature(
                salt,
                msg_hash,
                app.signature,
                cur.pk_root,
              )
            let next_state =
              if require_next_pk {
                expect bytearray.length(app.next_pk_root) == 32
                expect app.next_pk_root != cur.pk_root
                CosignerState {
                  pk_root: app.next_pk_root,
                  signer_nonce: cur.signer_nonce + 1,
                }
              } else {
                cur
              }
            walk_cosigners(
              nft_policy_id,
              msg_hash,
              rest_cosigners,
              rest_approvals,
              require_next_pk,
              idx + 1,
              app.signer_index,
              approved_count + 1,
              [next_state, ..acc_next_rev],
            )
          } else {
            expect app.signer_index > idx
            walk_cosigners(
              nft_policy_id,
              msg_hash,
              rest_cosigners,
              approvals,
              require_next_pk,
              idx + 1,
              prev_idx,
              approved_count,
              [cur, ..acc_next_rev],
            )
          }
        }
      }
  }
}

fn verify_quorum_and_rotate(
  nft_policy_id: PolicyId,
  msg_hash: ByteArray,
  datum: MultisigDatum,
  approvals: List<CosignerApproval>,
  require_next_pk: Bool,
) -> List<CosignerState> {
  let total_cosigners = list.length(datum.cosigners)
  expect total_cosigners >= 1 && total_cosigners <= 5
  expect datum.threshold >= 1 && datum.threshold <= total_cosigners

  let (next_cosigners, approved_count) =
    walk_cosigners(
      nft_policy_id,
      msg_hash,
      datum.cosigners,
      approvals,
      require_next_pk,
      0,
      -1,
      0,
      [],
    )

  expect approved_count >= datum.threshold
  next_cosigners
}

/// On-chain M-of-N Post-Quantum Multisig Smart Contract Wallet (`wallet_multisig_pq`).
/// Supports selective per-signer WOTS+ rotation, withdraw-zero batching, and Conway staking.
validator wallet_multisig_pq(nft_policy_id: PolicyId) {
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

  withdraw(redeemer: MultisigRedeemer, account: Credential, tx: Transaction) {
    expect Script(own_hash) = account
    let state_input = find_unique_state_input(tx.inputs, own_hash, nft_policy_id)
    let datum = extract_multisig_datum(state_input.output)
    let msg_hash = compute_tx_sig_hash(nft_policy_id, datum.tx_nonce, tx)

    when redeemer is {
      MultisigSpendAndRotate { approvals } -> {
        let next_cosigners =
          verify_quorum_and_rotate(
            nft_policy_id,
            msg_hash,
            datum,
            approvals,
            True,
          )
        let state_output = find_unique_state_output(tx.outputs, nft_policy_id)
        let address_preserved = state_output.address == state_input.output.address
        let no_ref_script = state_output.reference_script == None
        let expected_datum =
          MultisigDatum {
            version: datum.version,
            threshold: datum.threshold,
            cosigners: next_cosigners,
            tx_nonce: datum.tx_nonce + 1,
          }
        let datum_updated = state_output.datum == InlineDatum(expected_datum)

        address_preserved && no_ref_script && datum_updated
      }

      MultisigClose { approvals } -> {
        expect _ =
          verify_quorum_and_rotate(
            nft_policy_id,
            msg_hash,
            datum,
            approvals,
            False,
          )
        assets.quantity_of(tx.mint, nft_policy_id, state_token_name) == -1
      }

      MultisigMigrate { approvals, target_script_hash } -> {
        expect _ =
          verify_quorum_and_rotate(
            nft_policy_id,
            msg_hash,
            datum,
            approvals,
            False,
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
        valid_target && target_matches && has_inline_datum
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
// Unit Tests
// -----------------------------------------------------------------------------

const test_policy_id: PolicyId =
  #"a10fdb30ddc0373233281df50279369efe15a56bff1003d6cdc1245c"

const own_script_hash: ScriptHash =
  #"66666666666666666666666666666666666666666666666666666666"

const target_next_hash: ScriptHash =
  #"77777777777777777777777777777777777777777777777777777777"

const recipient_vkh: VerificationKeyHash =
  #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

const pool_kh: VerificationKeyHash =
  #"ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

fn msig_address() -> Address {
  from_script(own_script_hash) |> with_delegation_script(own_script_hash)
}

fn state_ref() -> OutputReference {
  OutputReference {
    transaction_id: #"1111111111111111111111111111111111111111111111111111111111111111",
    output_index: 0,
  }
}

fn vault_ref(idx: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"2222222222222222222222222222222222222222222222222222222222222222",
    output_index: idx,
  }
}

fn mk_state_input(datum: MultisigDatum) -> Input {
  Input {
    output_reference: state_ref(),
    output: Output {
      address: msig_address(),
      value: assets.merge(
        assets.from_lovelace(2_000_000),
        assets.from_asset(test_policy_id, state_token_name, 1),
      ),
      datum: InlineDatum(datum),
      reference_script: None,
    },
  }
}

fn mk_draft_state_input() -> Input {
  Input {
    output_reference: state_ref(),
    output: Output {
      address: msig_address(),
      value: assets.merge(
        assets.from_lovelace(2_000_000),
        assets.from_asset(test_policy_id, state_token_name, 1),
      ),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

fn mk_vault_input(idx: Int, lovelace: Int) -> Input {
  Input {
    output_reference: vault_ref(idx),
    output: Output {
      address: msig_address(),
      value: assets.from_lovelace(lovelace),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

fn mk_state_output(addr: Address, datum: MultisigDatum) -> Output {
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

fn derive_root(
  signer_index: Int,
  signer_nonce: Int,
  seed_prefix: ByteArray,
) -> ByteArray {
  let salt =
    derive_multisig_signer_salt(test_policy_id, signer_index, signer_nonce)
  let (_, root) = test_sign_digest(salt, seed_prefix, blake2b_256("init"))
  root
}

test multisig_2of3_cross_signer_rotation_succeeds() {
  // Initial 2-of-3 keys at signer_nonce = 0
  let pk0_0 = derive_root(0, 0, "cosigner0_n0")
  let pk1_0 = derive_root(1, 0, "cosigner1_n0")
  let pk2_0 = derive_root(2, 0, "cosigner2_n0")

  let pk0_1 = derive_root(0, 1, "cosigner0_n1")
  let pk1_1 = derive_root(1, 1, "cosigner1_n1")
  let pk2_1 = derive_root(2, 1, "cosigner2_n1")
  let pk2_2 = derive_root(2, 2, "cosigner2_n2")

  let d0 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: pk0_0, signer_nonce: 0 },
        CosignerState { pk_root: pk1_0, signer_nonce: 0 },
        CosignerState { pk_root: pk2_0, signer_nonce: 0 },
      ],
      tx_nonce: 0,
    }

  // Tx 0: Cosigners #0 and #2 approve; #1 stays untouched at signer_nonce = 0
  let d1 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: pk0_1, signer_nonce: 1 },
        CosignerState { pk_root: pk1_0, signer_nonce: 0 },
        CosignerState { pk_root: pk2_1, signer_nonce: 1 },
      ],
      tx_nonce: 1,
    }

  let draft_tx0 =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(1, 10_000_000)],
      outputs: [
        mk_state_output(msig_address(), d1),
        Output {
          address: from_verification_key(recipient_vkh),
          value: assets.from_lovelace(2_000_000),
          datum: NoDatum,
          reference_script: None,
        },
      ],
      fee: 1_050_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }

  let hash0 = compute_tx_sig_hash(test_policy_id, 0, draft_tx0)
  let (sig0_0, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 0, 0),
      "cosigner0_n0",
      hash0,
    )
  let (sig2_0, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 2, 0),
      "cosigner2_n0",
      hash0,
    )

  let tx0 =
    Transaction {
      ..draft_tx0,
      inputs: [mk_state_input(d0), mk_vault_input(1, 10_000_000)],
    }
  let tx0_ok =
    wallet_multisig_pq.spend(test_policy_id, None, Void, vault_ref(1), tx0) && wallet_multisig_pq.withdraw(
      test_policy_id,
      MultisigSpendAndRotate {
        approvals: [
          CosignerApproval {
            signer_index: 0,
            signature: sig0_0,
            next_pk_root: pk0_1,
          },
          CosignerApproval {
            signer_index: 2,
            signature: sig2_0,
            next_pk_root: pk2_1,
          },
        ],
      },
      Script(own_script_hash),
      tx0,
    )

  // Tx 1: Now cosigners #1 (still signer_nonce=0!) and #2 (signer_nonce=1) approve
  let d2 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: pk0_1, signer_nonce: 1 },
        CosignerState { pk_root: pk1_1, signer_nonce: 1 },
        CosignerState { pk_root: pk2_2, signer_nonce: 2 },
      ],
      tx_nonce: 2,
    }
  let draft_tx1 =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(2, 6_950_000)],
      outputs: [mk_state_output(msig_address(), d2)],
      fee: 1_050_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let hash1 = compute_tx_sig_hash(test_policy_id, 1, draft_tx1)
  let (sig1_0, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 1, 0),
      "cosigner1_n0",
      hash1,
    )
  let (sig2_1, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 2, 1),
      "cosigner2_n1",
      hash1,
    )
  let tx1 =
    Transaction {
      ..draft_tx1,
      inputs: [mk_state_input(d1), mk_vault_input(2, 6_950_000)],
    }
  let tx1_ok =
    wallet_multisig_pq.withdraw(
      test_policy_id,
      MultisigSpendAndRotate {
        approvals: [
          CosignerApproval {
            signer_index: 1,
            signature: sig1_0,
            next_pk_root: pk1_1,
          },
          CosignerApproval {
            signer_index: 2,
            signature: sig2_1,
            next_pk_root: pk2_2,
          },
        ],
      },
      Script(own_script_hash),
      tx1,
    )

  tx0_ok && tx1_ok
}

test multisig_3of5_spend_and_rotate_succeeds() {
  let d0 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 3,
      cosigners: [
        CosignerState { pk_root: derive_root(0, 0, "s0"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(1, 0, "s1"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(2, 0, "s2"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(3, 0, "s3"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(4, 0, "s4"), signer_nonce: 0 },
      ],
      tx_nonce: 0,
    }
  let pk0_next = derive_root(0, 1, "s0n")
  let pk2_next = derive_root(2, 1, "s2n")
  let pk4_next = derive_root(4, 1, "s4n")
  let d1 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 3,
      cosigners: [
        CosignerState { pk_root: pk0_next, signer_nonce: 1 },
        CosignerState { pk_root: derive_root(1, 0, "s1"), signer_nonce: 0 },
        CosignerState { pk_root: pk2_next, signer_nonce: 1 },
        CosignerState { pk_root: derive_root(3, 0, "s3"), signer_nonce: 0 },
        CosignerState { pk_root: pk4_next, signer_nonce: 1 },
      ],
      tx_nonce: 1,
    }

  let draft =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(1, 8_000_000)],
      outputs: [mk_state_output(msig_address(), d1)],
      fee: 1_500_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let h = compute_tx_sig_hash(test_policy_id, 0, draft)
  let (sig0, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 0, 0), "s0", h)
  let (sig2, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 2, 0), "s2", h)
  let (sig4, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 4, 0), "s4", h)

  let tx =
    Transaction {
      ..draft,
      inputs: [mk_state_input(d0), mk_vault_input(1, 8_000_000)],
    }
  wallet_multisig_pq.withdraw(
    test_policy_id,
    MultisigSpendAndRotate {
      approvals: [
        CosignerApproval {
          signer_index: 0,
          signature: sig0,
          next_pk_root: pk0_next,
        },
        CosignerApproval {
          signer_index: 2,
          signature: sig2,
          next_pk_root: pk2_next,
        },
        CosignerApproval {
          signer_index: 4,
          signature: sig4,
          next_pk_root: pk4_next,
        },
      ],
    },
    Script(own_script_hash),
    tx,
  )
}

fn setup_2of3_pair() -> (
  MultisigDatum,
  MultisigDatum,
  Transaction,
  CosignerApproval,
  CosignerApproval,
) {
  let d0 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: derive_root(0, 0, "a0"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(1, 0, "a1"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(2, 0, "a2"), signer_nonce: 0 },
      ],
      tx_nonce: 0,
    }
  let pk0_next = derive_root(0, 1, "a0n")
  let pk1_next = derive_root(1, 1, "a1n")
  let d1 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: pk0_next, signer_nonce: 1 },
        CosignerState { pk_root: pk1_next, signer_nonce: 1 },
        CosignerState { pk_root: derive_root(2, 0, "a2"), signer_nonce: 0 },
      ],
      tx_nonce: 1,
    }
  let draft =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(1, 5_000_000)],
      outputs: [mk_state_output(msig_address(), d1)],
      fee: 1_000_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let h = compute_tx_sig_hash(test_policy_id, 0, draft)
  let (sig0, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 0, 0), "a0", h)
  let (sig1, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 1, 0), "a1", h)
  let tx =
    Transaction {
      ..draft,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  (
    d0,
    d1,
    tx,
    CosignerApproval { signer_index: 0, signature: sig0, next_pk_root: pk0_next },
    CosignerApproval { signer_index: 1, signature: sig1, next_pk_root: pk1_next },
  )
}

test multisig_fails_on_duplicate_signer_index() fail {
  let (_, _, tx, app0, _) = setup_2of3_pair()
  wallet_multisig_pq.withdraw(
    test_policy_id,
    MultisigSpendAndRotate { approvals: [app0, app0] },
    Script(own_script_hash),
    tx,
  )
}

test multisig_fails_on_unsorted_signer_index() fail {
  let (_, _, tx, app0, app1) = setup_2of3_pair()
  wallet_multisig_pq.withdraw(
    test_policy_id,
    MultisigSpendAndRotate { approvals: [app1, app0] },
    Script(own_script_hash),
    tx,
  )
}

test multisig_fails_when_absent_cosigner_pk_root_altered() fail {
  let (d0, _, _, app0, app1) = setup_2of3_pair()
  let forged_d1 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: app0.next_pk_root, signer_nonce: 1 },
        CosignerState { pk_root: app1.next_pk_root, signer_nonce: 1 },
        // Attacker swaps absent cosigner #2's key!
        CosignerState { pk_root: derive_root(2, 9, "evil"), signer_nonce: 0 },
      ],
      tx_nonce: 1,
    }
  let forged_draft =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(1, 5_000_000)],
      outputs: [mk_state_output(msig_address(), forged_d1)],
      fee: 1_000_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let h = compute_tx_sig_hash(test_policy_id, 0, forged_draft)
  let (sig0, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 0, 0), "a0", h)
  let (sig1, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 1, 0), "a1", h)
  let forged_tx =
    Transaction {
      ..forged_draft,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  wallet_multisig_pq.withdraw(
    test_policy_id,
    MultisigSpendAndRotate {
      approvals: [
        CosignerApproval {
          signer_index: 0,
          signature: sig0,
          next_pk_root: app0.next_pk_root,
        },
        CosignerApproval {
          signer_index: 1,
          signature: sig1,
          next_pk_root: app1.next_pk_root,
        },
      ],
    },
    Script(own_script_hash),
    forged_tx,
  )
}

test multisig_fails_on_insufficient_quorum() fail {
  let (d0, _, _, app0, _) = setup_2of3_pair()
  let d1_only_one =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: app0.next_pk_root, signer_nonce: 1 },
        CosignerState { pk_root: derive_root(1, 0, "a1"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(2, 0, "a2"), signer_nonce: 0 },
      ],
      tx_nonce: 1,
    }
  let draft =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(1, 5_000_000)],
      outputs: [mk_state_output(msig_address(), d1_only_one)],
      fee: 1_000_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let h = compute_tx_sig_hash(test_policy_id, 0, draft)
  let (sig0, _) =
    test_sign_digest(derive_multisig_signer_salt(test_policy_id, 0, 0), "a0", h)
  let tx =
    Transaction {
      ..draft,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  wallet_multisig_pq.withdraw(
    test_policy_id,
    MultisigSpendAndRotate {
      approvals: [
        CosignerApproval {
          signer_index: 0,
          signature: sig0,
          next_pk_root: app0.next_pk_root,
        },
      ],
    },
    Script(own_script_hash),
    tx,
  )
}

test multisig_close_and_migrate_succeed() {
  let d0 =
    MultisigDatum {
      version: multisig_pq_version,
      threshold: 2,
      cosigners: [
        CosignerState { pk_root: derive_root(0, 0, "c0"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(1, 0, "c1"), signer_nonce: 0 },
        CosignerState { pk_root: derive_root(2, 0, "c2"), signer_nonce: 0 },
      ],
      tx_nonce: 0,
    }

  let close_base =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(1, 5_000_000)],
      outputs: [
        Output {
          address: from_verification_key(recipient_vkh),
          value: assets.from_lovelace(6_000_000),
          datum: NoDatum,
          reference_script: None,
        },
      ],
      mint: assets.from_asset(test_policy_id, state_token_name, -1),
      fee: 1_000_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let close_hash = compute_tx_sig_hash(test_policy_id, 0, close_base)
  let (c_sig0, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 0, 0),
      "c0",
      close_hash,
    )
  let (c_sig2, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 2, 0),
      "c2",
      close_hash,
    )
  let close_tx =
    Transaction {
      ..close_base,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  let close_ok =
    wallet_multisig_pq.withdraw(
      test_policy_id,
      MultisigClose {
        approvals: [
          CosignerApproval {
            signer_index: 0,
            signature: c_sig0,
            next_pk_root: #"",
          },
          CosignerApproval {
            signer_index: 2,
            signature: c_sig2,
            next_pk_root: #"",
          },
        ],
      },
      Script(own_script_hash),
      close_tx,
    )

  let mig_addr =
    from_script(target_next_hash) |> with_delegation_script(target_next_hash)
  let mig_base =
    Transaction {
      ..placeholder,
      inputs: [mk_draft_state_input(), mk_vault_input(1, 5_000_000)],
      outputs: [mk_state_output(mig_addr, d0)],
      fee: 1_000_000,
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let mig_hash = compute_tx_sig_hash(test_policy_id, 0, mig_base)
  let (m_sig1, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 1, 0),
      "c1",
      mig_hash,
    )
  let (m_sig2, _) =
    test_sign_digest(
      derive_multisig_signer_salt(test_policy_id, 2, 0),
      "c2",
      mig_hash,
    )
  let mig_tx =
    Transaction {
      ..mig_base,
      inputs: [mk_state_input(d0), mk_vault_input(1, 5_000_000)],
    }
  let mig_ok =
    wallet_multisig_pq.withdraw(
      test_policy_id,
      MultisigMigrate {
        approvals: [
          CosignerApproval {
            signer_index: 1,
            signature: m_sig1,
            next_pk_root: #"",
          },
          CosignerApproval {
            signer_index: 2,
            signature: m_sig2,
            next_pk_root: #"",
          },
        ],
        target_script_hash: target_next_hash,
      },
      Script(own_script_hash),
      mig_tx,
    )

  close_ok && mig_ok
}

test multisig_publish_delegation_requires_withdrawal() {
  let cert =
    DelegateCredential {
      credential: Script(own_script_hash),
      delegate: DelegateBoth {
        stake_pool: pool_kh,
        delegate_representative: AlwaysAbstain,
      },
    }
  let ok_tx =
    Transaction {
      ..placeholder,
      certificates: [cert],
      withdrawals: [Pair(Script(own_script_hash), 0)],
    }
  let bad_tx = Transaction { ..placeholder, certificates: [cert] }

  wallet_multisig_pq.publish(test_policy_id, Void, cert, ok_tx) && !wallet_multisig_pq.publish(
    test_policy_id,
    Void,
    cert,
    bad_tx,
  )
}
