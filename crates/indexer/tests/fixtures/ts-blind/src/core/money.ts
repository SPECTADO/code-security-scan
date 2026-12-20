export const round = (n: number) => Math.round(n * 100) / 100;

export function format(n: number, currency = "EUR") {
  return `${round(n)} ${currency}`;
}
