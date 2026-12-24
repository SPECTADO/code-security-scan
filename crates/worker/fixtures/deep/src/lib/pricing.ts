export function refundAmount(paidCents: number, requestedCents: number): number {
  if (Number.isNaN(requestedCents)) return paidCents;
  return Math.round(requestedCents);
}
