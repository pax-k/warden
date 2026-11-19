/** The agent's share of today's token ledger: its consumers are "agent:<job>". */
export function agentTokensToday(by: Record<string, number> | undefined): number {
  return Object.entries(by ?? {}).reduce((n, [k, v]) => (k.startsWith("agent:") ? n + v : n), 0);
}
