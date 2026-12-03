import type {
  AccountInfo,
  Action,
  AssetMetadata,
  BlockInfo,
  GovernanceProposalInfo,
  IEvaluator,
  IFetcher,
  ISubmitter,
  Protocol,
  TransactionInfo,
  UTxO,
} from "@meshsdk/core";

export class InMemoryMockProvider
  implements IFetcher, ISubmitter, IEvaluator
{
  private readonly addressUtxos = new Map<string, UTxO[]>();
  private readonly utxoByRef = new Map<string, UTxO>();
  private readonly accounts = new Map<string, AccountInfo>();
  public readonly submittedTxs: string[] = [];

  setAccountInfo(address: string, info: AccountInfo): void {
    this.accounts.set(address, info);
  }

  setAddressUtxos(address: string, utxos: UTxO[]): void {
    this.addressUtxos.set(address, utxos);
    for (const u of utxos) {
      this.utxoByRef.set(`${u.input.txHash}#${u.input.outputIndex}`, u);
    }
  }

  registerUtxo(utxo: UTxO): void {
    const existing = this.addressUtxos.get(utxo.output.address) ?? [];
    this.setAddressUtxos(utxo.output.address, [...existing, utxo]);
  }

  async fetchAddressUTxOs(address: string, asset?: string): Promise<UTxO[]> {
    const utxos = this.addressUtxos.get(address) ?? [];
    if (!asset) return utxos;
    const normalized = asset.toLowerCase();
    return utxos.filter((u) =>
      u.output.amount.some((a) => a.unit.toLowerCase() === normalized)
    );
  }

  async fetchUTxOs(hash: string, index?: number): Promise<UTxO[]> {
    const results: UTxO[] = [];
    for (const u of this.utxoByRef.values()) {
      if (u.input.txHash === hash && (index === undefined || u.input.outputIndex === index)) {
        results.push(u);
      }
    }
    return results;
  }

  async fetchProtocolParameters(): Promise<Protocol> {
    throw new Error("Mock protocol parameters not configured");
  }

  async fetchAccountInfo(address: string): Promise<AccountInfo> {
    const info = this.accounts.get(address);
    if (!info) {
      throw new Error(`Account not found in mock: ${address}`);
    }
    return info;
  }

  async fetchAddressTxs(_address: string): Promise<TransactionInfo[]> {
    return [];
  }

  async fetchAssetAddresses(
    _asset: string
  ): Promise<{ address: string; quantity: string }[]> {
    return [];
  }

  async fetchAssetMetadata(_asset: string): Promise<AssetMetadata> {
    return {};
  }

  async fetchBlockInfo(_hash: string): Promise<BlockInfo> {
    throw new Error("Not implemented in mock");
  }

  async fetchCollectionAssets(): Promise<{
    assets: { unit: string; quantity: string }[];
    next?: string | number | null;
  }> {
    return { assets: [] };
  }

  async fetchHandle(_handle: string): Promise<object> {
    return {};
  }

  async fetchHandleAddress(_handle: string): Promise<string> {
    return "";
  }

  async fetchTxInfo(_hash: string): Promise<TransactionInfo> {
    throw new Error("Not implemented in mock");
  }

  async fetchGovernanceProposal(): Promise<GovernanceProposalInfo> {
    throw new Error("Not implemented in mock");
  }

  async fetchCostModels(_epoch?: number): Promise<number[][]> {
    return [];
  }

  async get(_url: string): Promise<unknown> {
    return {};
  }

  async evaluateTx(_tx: string): Promise<Omit<Action, "data">[]> {
    return [];
  }

  async submitTx(tx: string): Promise<string> {
    this.submittedTxs.push(tx);
    return "00".repeat(32);
  }
}
