// Linear-time string helpers. They replace regular expressions such as `/=+$/` and
// `/^\/+|\/+$/g`, which backtrack quadratically on a long run of the character that is not at
// the end of the input.

/** Removes every trailing `ch` (one character) from `s`. */
export function trimEndChar(s: string, ch: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === ch) end--;
  return s.slice(0, end);
}

/** Removes every leading and trailing `ch` (one character) from `s`. */
export function trimChar(s: string, ch: string): string {
  let start = 0;
  while (start < s.length && s[start] === ch) start++;
  return trimEndChar(s.slice(start), ch);
}

/** Inserts `sep` between each group of three digits of a non-negative integer text. */
export function groupThousands(digits: string, sep: string): string {
  const head = digits.length % 3 || 3;
  let out = digits.slice(0, head);
  for (let i = head; i < digits.length; i += 3) out += sep + digits.slice(i, i + 3);
  return out;
}
