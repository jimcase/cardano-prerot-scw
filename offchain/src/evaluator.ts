import type { IEvaluator, IFetcher, Network } from "@meshsdk/core";
import { OfflineEvaluatorScalus } from "@meshsdk/core-cst";

/**
 * Create a 100% local Plutus script evaluator backed by Scalus so transaction bodies
 * and redeemers are never leaked to external evaluator APIs prior to submission.
 */
export function createLocalEvaluator(
  fetcher: IFetcher,
  network?: Network
): IEvaluator {
  return new OfflineEvaluatorScalus(fetcher, network);
}
