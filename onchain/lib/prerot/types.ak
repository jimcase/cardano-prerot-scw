use aiken/crypto.{ScriptHash, VerificationKeyHash}

/// Fixed asset name for the singleton state thread NFT.
pub const state_token_name: ByteArray = "SCW_STATE"

/// Current wallet protocol version stored in `WalletDatum`.
pub const current_version: Int = 1

/// Inline datum attached to the unique State UTxO carrying the Thread NFT.
pub type WalletDatum {
  /// Protocol version (starts at 1; enables future Phase 4 migration tracking).
  version: Int,
  /// `blake2b_256` hash of the 28-byte pre-rotated `VerificationKeyHash`.
  next_key_digest: ByteArray,
  /// Monotonic rotation counter, matching the off-chain HD key derivation index.
  nonce: Int,
}

/// Redeemer for the one-shot Thread NFT minting policy.
pub type ThreadNftRedeemer {
  /// Initial mint of 1 Thread NFT by consuming the parameterized `OutputReference`.
  MintState
  /// Cleanly burn the Thread NFT when closing the wallet.
  BurnState
}

/// Redeemer for the withdraw-zero staking validator of the wallet.
pub type WalletRedeemer {
  /// Reveal current pre-rotated VKH, sign with it, and commit to the next VKH digest.
  SpendAndRotate {
    revealed_vkh: VerificationKeyHash,
    new_next_key_digest: ByteArray,
  }
  /// Reveal current pre-rotated VKH, sign with it, and burn the Thread NFT to close.
  Close { revealed_vkh: VerificationKeyHash }
  /// Phase 4 post-quantum migration: move the Thread NFT to a new validator script hash.
  Migrate {
    revealed_vkh: VerificationKeyHash,
    target_script_hash: ScriptHash,
  }
}
