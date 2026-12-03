use aiken/collection/list
use aiken/crypto.{ScriptHash, VerificationKeyHash, blake2b_256}
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, Input, Output, Transaction}
use prerot/types.{WalletDatum, state_token_name}

/// Verify that `revealed_vkh` is a valid 28-byte VerificationKeyHash whose
/// `blake2b_256` digest matches `datum.next_key_digest` and that the transaction
/// is signed by `revealed_vkh`.
pub fn verify_key_auth(
  datum: WalletDatum,
  revealed_vkh: VerificationKeyHash,
  tx: Transaction,
) -> Bool {
  let valid_vkh_len = bytearray.length(revealed_vkh) == 28
  let hash_matches = blake2b_256(revealed_vkh) == datum.next_key_digest
  let is_signed = list.has(tx.extra_signatories, revealed_vkh)
  valid_vkh_len && hash_matches && is_signed
}

/// Verify key authorization plus strict forward rotation to a fresh 32-byte digest.
pub fn verify_rotation(
  datum: WalletDatum,
  revealed_vkh: VerificationKeyHash,
  new_digest: ByteArray,
  tx: Transaction,
) -> Bool {
  let auth_ok = verify_key_auth(datum, revealed_vkh, tx)
  let valid_digest_len = bytearray.length(new_digest) == 32
  let digest_rotated = new_digest != datum.next_key_digest
  auth_ok && valid_digest_len && digest_rotated
}

/// Locate the unique State UTxO in `inputs` residing at `Script(own_hash)` and
/// holding exactly 1 Thread NFT (`nft_policy_id`, `state_token_name`).
pub fn find_unique_state_input(
  inputs: List<Input>,
  own_hash: ScriptHash,
  nft_policy_id: PolicyId,
) -> Input {
  let matches =
    list.filter(
      inputs,
      fn(input) {
        input.output.address.payment_credential == Script(own_hash) && assets.quantity_of(
          input.output.value,
          nft_policy_id,
          state_token_name,
        ) == 1
      },
    )
  expect [state_input] = matches
  state_input
}

/// Locate the unique State UTxO in `outputs` holding exactly 1 Thread NFT.
pub fn find_unique_state_output(
  outputs: List<Output>,
  nft_policy_id: PolicyId,
) -> Output {
  let matches =
    list.filter(
      outputs,
      fn(output) {
        assets.quantity_of(output.value, nft_policy_id, state_token_name) == 1
      },
    )
  expect [state_output] = matches
  state_output
}

/// Extract and validate `WalletDatum` from an `InlineDatum` on a State UTxO.
pub fn extract_wallet_datum(output: Output) -> WalletDatum {
  expect InlineDatum(raw_datum) = output.datum
  expect wallet_datum: WalletDatum = raw_datum
  wallet_datum
}
