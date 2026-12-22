import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import { trimChar } from "@/lib/text";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

/** `https://github.com/acme/payments-api` -> `acme/payments-api`. */
export function repoShortName(url: string): string {
  try {
    const u = new URL(url);
    return trimChar(u.pathname, "/") || url;
  } catch {
    return url;
  }
}

export function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  const first = parts[0]?.[0] ?? "?";
  const second = parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? "") : (parts[0]?.[1] ?? "");
  return (first + second).toUpperCase();
}

/** Stable hue for an avatar from a string (user id or name). */
export function hueFor(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return h % 360;
}
