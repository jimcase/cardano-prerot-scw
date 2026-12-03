use cardano/transaction.{OutputReference, Transaction, placeholder}

/// Provably unspendable validator used to lock Reference Script UTxOs
/// immutably on-chain (Phase 3).
validator ref_lock {
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    _own_ref: OutputReference,
    _tx: Transaction,
  ) {
    False
  }

  else(_) {
    fail
  }
}

test ref_lock_always_fails() fail {
  let oref =
    OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000000",
      output_index: 0,
    }
  ref_lock.spend(None, Void, oref, placeholder)
}
