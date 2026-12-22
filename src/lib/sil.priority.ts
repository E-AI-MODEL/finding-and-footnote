import type { Comparison } from "./sil.schema";

// Reading priority only; this does not change the engine's assessment.
const LOSS_WEIGHT = { instruction_loss: 3, temporal_loss: 2, semantic_loss: 2, representation_divergence: 1, delivery_gap: 2 };
const CHAIN_WEIGHT: Record<string, number> = { N12: 3, N13: 3, N06: 2, N09: 2, N08: 1, N10: 1 };

export function silImpact(claim: Comparison, chains: readonly string[] = []): number {
  const type = claim.sil_classification?.suspected_loss_type;
  if (!type) return 0;
  return LOSS_WEIGHT[type] * Math.max(1, ...chains.map(chain => CHAIN_WEIGHT[chain] ?? 1));
}
