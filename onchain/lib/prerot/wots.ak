use aiken/builtin
use aiken/collection/list
use aiken/crypto.{blake2b_256}
use aiken/interval.{Finite, NegativeInfinity, PositiveInfinity}
use cardano/address.{Credential, Inline, Pointer, Script, VerificationKey}
use cardano/assets.{AssetName, PolicyId}
use cardano/certificate.{
  AlwaysAbstain, AlwaysNoConfidence, Certificate, Delegate,
  DelegateBlockProduction, DelegateBoth, DelegateCredential,
  DelegateRepresentative, DelegateVote, RegisterAndDelegateCredential,
  RegisterCredential, Registered, UnregisterCredential,
}
use cardano/transaction.{
  DatumHash, InlineDatum, Input, NoDatum, Output, Transaction, ValidityRange,
}

/// WOTS+ parameters: Winternitz w=16, n=32 bytes (Blake2b-256),
/// len1=64 message nibbles + len2=3 checksum nibbles = 67 chains * 32 bytes = 2144 bytes.
pub const wots_sig_length: Int = 2144

/// Protocol version identifier stored in `PqWalletDatum`.
pub const pq_version: Int = 2

/// Derive a 16-byte domain-separated per-transaction salt from `(nft_policy_id, nonce)`.
pub fn derive_tx_salt(nft_policy_id: PolicyId, nonce: Int) -> ByteArray {
  builtin.slice_bytearray(
    0,
    16,
    blake2b_256(
      builtin.append_bytearray(
        nft_policy_id,
        builtin.integer_to_bytearray(True, 4, nonce),
      ),
    ),
  )
}

/// Single Winternitz PRF step: `blake2b_256(step || chain_idx || salt || val)`.
pub fn chain_hash(
  chain_prefix: ByteArray,
  step: Int,
  val: ByteArray,
) -> ByteArray {
  blake2b_256(
    builtin.cons_bytearray(step, builtin.append_bytearray(chain_prefix, val)),
  )
}

fn do_finish_chain(
  chain_prefix: ByteArray,
  current_step: Int,
  val: ByteArray,
) -> ByteArray {
  if current_step >= 15 {
    val
  } else {
    do_finish_chain(
      chain_prefix,
      current_step + 1,
      blake2b_256(
        builtin.cons_bytearray(
          current_step,
          builtin.append_bytearray(chain_prefix, val),
        ),
      ),
    )
  }
}

/// Advance a WOTS+ chain from `current_step` to step 15 (the public key endpoint).
pub fn finish_chain(
  salt: ByteArray,
  chain_idx: Int,
  current_step: Int,
  val: ByteArray,
) -> ByteArray {
  let chain_prefix = builtin.cons_bytearray(chain_idx, salt)
  do_finish_chain(chain_prefix, current_step, val)
}

fn fold_message_chains(
  salt: ByteArray,
  msg: ByteArray,
  signature: ByteArray,
  byte_idx: Int,
  acc: ByteArray,
  csum: Int,
) -> (ByteArray, Int) {
  if byte_idx >= 32 {
    (acc, csum)
  } else {
    let b = builtin.index_bytearray(msg, byte_idx)
    let hi = b / 16
    let lo = b % 16
    let idx_hi = 2 * byte_idx
    let idx_lo = idx_hi + 1

    let pk_hi =
      finish_chain(
        salt,
        idx_hi,
        hi,
        builtin.slice_bytearray(idx_hi * 32, 32, signature),
      )
    let acc1 = blake2b_256(builtin.append_bytearray(acc, pk_hi))

    let pk_lo =
      finish_chain(
        salt,
        idx_lo,
        lo,
        builtin.slice_bytearray(idx_lo * 32, 32, signature),
      )
    let acc2 = blake2b_256(builtin.append_bytearray(acc1, pk_lo))

    let next_csum = csum + ( 15 - hi ) + ( 15 - lo )
    fold_message_chains(salt, msg, signature, byte_idx + 1, acc2, next_csum)
  }
}

/// Recompute the 32-byte WOTS+ public key root from `(salt, msg, signature)`.
pub fn compute_pk_root_from_sig(
  salt: ByteArray,
  msg: ByteArray,
  signature: ByteArray,
) -> ByteArray {
  expect builtin.length_of_bytearray(msg) == 32
  expect builtin.length_of_bytearray(signature) == wots_sig_length

  let init_acc = blake2b_256("WOTS_PK_ROOT")
  let (msg_acc, csum) =
    fold_message_chains(salt, msg, signature, 0, init_acc, 0)

  let c0 = csum / 256
  let c1 = csum / 16 % 16
  let c2 = csum % 16

  let pk_64 =
    finish_chain(salt, 64, c0, builtin.slice_bytearray(64 * 32, 32, signature))
  let acc_64 = blake2b_256(builtin.append_bytearray(msg_acc, pk_64))

  let pk_65 =
    finish_chain(salt, 65, c1, builtin.slice_bytearray(65 * 32, 32, signature))
  let acc_65 = blake2b_256(builtin.append_bytearray(acc_64, pk_65))

  let pk_66 =
    finish_chain(salt, 66, c2, builtin.slice_bytearray(66 * 32, 32, signature))
  blake2b_256(builtin.append_bytearray(acc_65, pk_66))
}

/// Verify a 2,144-byte WOTS+ signature against `expected_pk_root`.
pub fn verify_wots_signature(
  salt: ByteArray,
  msg: ByteArray,
  signature: ByteArray,
  expected_pk_root: ByteArray,
) -> Bool {
  builtin.length_of_bytearray(expected_pk_root) == 32 && compute_pk_root_from_sig(
    salt,
    msg,
    signature,
  ) == expected_pk_root
}

fn encode_credential(cred: Credential) -> ByteArray {
  when cred is {
    VerificationKey(h) -> builtin.cons_bytearray(0, h)
    Script(h) -> builtin.cons_bytearray(1, h)
  }
}

fn encode_output_credentials(output: Output) -> ByteArray {
  let pay_bytes = encode_credential(output.address.payment_credential)
  let stake_bytes =
    when output.address.stake_credential is {
      None -> #[0]
      Some(Inline(cred)) -> builtin.cons_bytearray(1, encode_credential(cred))
      Some(Pointer { .. }) -> #[2]
    }
  builtin.append_bytearray(pay_bytes, stake_bytes)
}

fn encode_drep(drep: DelegateRepresentative) -> ByteArray {
  when drep is {
    Registered(c) -> builtin.cons_bytearray(0, encode_credential(c))
    AlwaysAbstain -> #[1]
    AlwaysNoConfidence -> #[2]
  }
}

fn encode_delegate(del: Delegate) -> ByteArray {
  when del is {
    DelegateBlockProduction { stake_pool } ->
      builtin.cons_bytearray(0, stake_pool)
    DelegateVote { delegate_representative } ->
      builtin.cons_bytearray(1, encode_drep(delegate_representative))
    DelegateBoth { stake_pool, delegate_representative } ->
      builtin.cons_bytearray(
        2,
        builtin.append_bytearray(
          stake_pool,
          encode_drep(delegate_representative),
        ),
      )
  }
}

fn hash_non_ada_assets(
  items: List<(PolicyId, AssetName, Int)>,
  acc: ByteArray,
) -> ByteArray {
  when items is {
    [] -> acc
    [(pid, name, qty), ..rest] ->
      if pid == "" {
        hash_non_ada_assets(rest, acc)
      } else {
        let entry =
          builtin.append_bytearray(
            pid,
            builtin.append_bytearray(
              name,
              builtin.integer_to_bytearray(True, 8, qty),
            ),
          )
        let next_acc = blake2b_256(builtin.append_bytearray(acc, entry))
        hash_non_ada_assets(rest, next_acc)
      }
  }
}

fn encode_output_datum(output: Output) -> ByteArray {
  when output.datum is {
    NoDatum -> #[0]
    DatumHash(dh) -> builtin.cons_bytearray(1, dh)
    InlineDatum(d) ->
      builtin.cons_bytearray(2, blake2b_256(builtin.serialise_data(d)))
  }
}

fn hash_inputs(inputs: List<Input>, acc: ByteArray) -> ByteArray {
  when inputs is {
    [] -> acc
    [head, ..tail] -> {
      let item =
        builtin.append_bytearray(
          head.output_reference.transaction_id,
          builtin.integer_to_bytearray(True, 4, head.output_reference.output_index),
        )
      hash_inputs(tail, blake2b_256(builtin.append_bytearray(acc, item)))
    }
  }
}

fn hash_outputs(outputs: List<Output>, acc: ByteArray) -> ByteArray {
  when outputs is {
    [] -> acc
    [head, ..tail] -> {
      let cred_bytes = encode_output_credentials(head)
      let lovelace_bytes =
        builtin.integer_to_bytearray(True, 8, assets.lovelace_of(head.value))
      let asset_acc =
        hash_non_ada_assets(assets.flatten(head.value), blake2b_256("ASSETS"))
      let datum_bytes = encode_output_datum(head)
      let payload =
        builtin.append_bytearray(
          acc,
          builtin.append_bytearray(
            cred_bytes,
            builtin.append_bytearray(
              lovelace_bytes,
              builtin.append_bytearray(asset_acc, datum_bytes),
            ),
          ),
        )
      hash_outputs(tail, blake2b_256(payload))
    }
  }
}

fn hash_mint(
  items: List<(PolicyId, AssetName, Int)>,
  acc: ByteArray,
) -> ByteArray {
  when items is {
    [] -> acc
    [(pid, name, qty), ..tail] -> {
      let sign_byte =
        if qty >= 0 {
          1
        } else {
          0
        }
      let abs_qty =
        if qty >= 0 {
          qty
        } else {
          -qty
        }
      let qty_bytes =
        builtin.cons_bytearray(
          sign_byte,
          builtin.integer_to_bytearray(True, 8, abs_qty),
        )
      let payload =
        builtin.append_bytearray(
          acc,
          builtin.append_bytearray(
            pid,
            builtin.append_bytearray(name, qty_bytes),
          ),
        )
      hash_mint(tail, blake2b_256(payload))
    }
  }
}

fn hash_validity_range(range: ValidityRange, acc: ByteArray) -> ByteArray {
  let lo_bytes =
    when range.lower_bound.bound_type is {
      NegativeInfinity -> #[0]
      Finite(ms) ->
        builtin.cons_bytearray(1, builtin.integer_to_bytearray(True, 8, ms))
      PositiveInfinity -> #[2]
    }
  let hi_bytes =
    when range.upper_bound.bound_type is {
      PositiveInfinity -> #[0]
      Finite(ms) ->
        builtin.cons_bytearray(1, builtin.integer_to_bytearray(True, 8, ms))
      NegativeInfinity -> #[2]
    }
  blake2b_256(
    builtin.append_bytearray(acc, builtin.append_bytearray(lo_bytes, hi_bytes)),
  )
}

fn hash_withdrawals(
  withdrawals: Pairs<Credential, Int>,
  acc: ByteArray,
) -> ByteArray {
  when withdrawals is {
    [] -> acc
    [Pair(cred, amount), ..tail] -> {
      let payload =
        builtin.append_bytearray(
          acc,
          builtin.append_bytearray(
            encode_credential(cred),
            builtin.integer_to_bytearray(True, 8, amount),
          ),
        )
      hash_withdrawals(tail, blake2b_256(payload))
    }
  }
}

fn hash_certificates(certs: List<Certificate>, acc: ByteArray) -> ByteArray {
  when certs is {
    [] -> acc
    [cert, ..tail] -> {
      let cert_bytes =
        when cert is {
          RegisterCredential { credential, .. } ->
            builtin.cons_bytearray(0, encode_credential(credential))
          UnregisterCredential { credential, .. } ->
            builtin.cons_bytearray(1, encode_credential(credential))
          DelegateCredential { credential, delegate } ->
            builtin.cons_bytearray(
              2,
              builtin.append_bytearray(
                encode_credential(credential),
                encode_delegate(delegate),
              ),
            )
          RegisterAndDelegateCredential { credential, delegate, deposit } ->
            builtin.cons_bytearray(
              3,
              builtin.append_bytearray(
                encode_credential(credential),
                builtin.append_bytearray(
                  encode_delegate(delegate),
                  builtin.integer_to_bytearray(True, 8, deposit),
                ),
              ),
            )
          _ ->
            builtin.cons_bytearray(
              0xff,
              blake2b_256(builtin.serialise_data(cert)),
            )
        }
      hash_certificates(
        tail,
        blake2b_256(builtin.append_bytearray(acc, cert_bytes)),
      )
    }
  }
}

/// Deterministic 32-byte transaction signing digest computed strictly from
/// ledger-fixed transaction fields (`nft_policy_id`, `nonce`, `fee`, `inputs`,
/// `outputs`, `mint`, `validity_range`, `withdrawals`, `certificates`),
/// avoiding the circular dependency between redeemers and `script_data_hash`.
pub fn compute_tx_sig_hash(
  nft_policy_id: PolicyId,
  nonce: Int,
  tx: Transaction,
) -> ByteArray {
  let h0 =
    blake2b_256(
      builtin.append_bytearray(
        nft_policy_id,
        builtin.append_bytearray(
          builtin.integer_to_bytearray(True, 4, nonce),
          builtin.integer_to_bytearray(True, 8, tx.fee),
        ),
      ),
    )
  let h1 = hash_inputs(tx.inputs, h0)
  let h2 = hash_outputs(tx.outputs, h1)
  let h3 = hash_mint(assets.flatten(tx.mint), h2)
  let h4 = hash_validity_range(tx.validity_range, h3)
  let h5 = hash_withdrawals(tx.withdrawals, h4)
  hash_certificates(tx.certificates, h5)
}

/// Helper used by tests to sign a 32-byte digest with deterministic WOTS+ secrets.
pub fn test_sign_digest(
  salt: ByteArray,
  seed_prefix: ByteArray,
  msg: ByteArray,
) -> (ByteArray, ByteArray) {
  let sig_and_pks =
    list.range(0, 66)
      |> list.map(
          fn(chain_idx) {
            let sk =
              blake2b_256(
                builtin.cons_bytearray(chain_idx, seed_prefix),
              )
            let pk = finish_chain(salt, chain_idx, 0, sk)
            let step =
              if chain_idx < 64 {
                let b = builtin.index_bytearray(msg, chain_idx / 2)
                if chain_idx % 2 == 0 {
                  b / 16
                } else {
                  b % 16
                }
              } else {
                let csum = compute_checksum_for_test(msg, 0, 0)
                if chain_idx == 64 {
                  csum / 256
                } else if chain_idx == 65 {
                  csum / 16 % 16
                } else {
                  csum % 16
                }
              }
            let chain_prefix = builtin.cons_bytearray(chain_idx, salt)
            let sig_elem = advance_steps(chain_prefix, 0, step, sk)
            (sig_elem, pk)
          },
        )

  let signature =
    list.foldl(
      sig_and_pks,
      #"",
      fn(pair, acc) { builtin.append_bytearray(acc, pair.1st) },
    )
  let pk_root =
    list.foldl(
      sig_and_pks,
      blake2b_256("WOTS_PK_ROOT"),
      fn(pair, acc) { blake2b_256(builtin.append_bytearray(acc, pair.2nd)) },
    )
  (signature, pk_root)
}

fn advance_steps(
  chain_prefix: ByteArray,
  cur: Int,
  target: Int,
  val: ByteArray,
) -> ByteArray {
  if cur >= target {
    val
  } else {
    advance_steps(
      chain_prefix,
      cur + 1,
      target,
      chain_hash(chain_prefix, cur, val),
    )
  }
}

fn compute_checksum_for_test(msg: ByteArray, byte_idx: Int, acc: Int) -> Int {
  if byte_idx >= 32 {
    acc
  } else {
    let b = builtin.index_bytearray(msg, byte_idx)
    let hi = b / 16
    let lo = b % 16
    compute_checksum_for_test(
      msg,
      byte_idx + 1,
      acc + ( 15 - hi ) + ( 15 - lo ),
    )
  }
}

/// Protocol version identifier stored in `MultisigDatum`.
pub const multisig_pq_version: Int = 3

/// Derive a 16-byte per-signer isolated domain salt from
/// `(nft_policy_id, signer_index, signer_nonce)` so cosigners never share
/// WOTS+ masks and non-participating cosigners can keep their committed
/// `pk_root` intact across unrelated `tx_nonce` increments.
pub fn derive_multisig_signer_salt(
  nft_policy_id: PolicyId,
  signer_index: Int,
  signer_nonce: Int,
) -> ByteArray {
  builtin.slice_bytearray(
    0,
    16,
    blake2b_256(
      builtin.append_bytearray(
        "MSIG",
        builtin.append_bytearray(
          nft_policy_id,
          builtin.append_bytearray(
            builtin.integer_to_bytearray(True, 4, signer_index),
            builtin.integer_to_bytearray(True, 4, signer_nonce),
          ),
        ),
      ),
    ),
  )
}
