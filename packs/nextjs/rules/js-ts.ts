// Rule tests for packs/nextjs/rules/js-ts.yaml (semgrep --test). An annotation applies to the
// next line. The file starts with the directive on purpose: two rules need it.
"use client";

import * as path from "path";
// ruleid: css.pack.nextjs.client-server-module
import * as fs from "fs";
import { z } from "zod";

const process: any = {};
const nextConfig: any = {};
const fsp: any = {};

export function publicEnvCases() {
  // ruleid: css.pack.nextjs.public-env-secret
  const a = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;
  // ruleid: css.pack.nextjs.public-env-secret
  const b = process.env["NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"];
  // ok: css.pack.nextjs.public-env-secret
  const c = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;
  // ok: css.pack.nextjs.public-env-secret
  const d = process.env.NEXT_PUBLIC_SITE_URL;
  // ok: css.pack.nextjs.public-env-secret
  const e = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
}

export const configEnvCases = {
  a: () => {
    // ruleid: css.pack.nextjs.config-env-secret, css.pack.nextjs.client-server-env
    const nextConfig = { env: { STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY } };
    return nextConfig;
  },
  b: () => {
    // ok: css.pack.nextjs.config-env-secret
    // ruleid: css.pack.nextjs.client-server-env
    const nextConfig = { env: { SITE_NAME: "shop", API_BASE: process.env.API_BASE } };
    return nextConfig;
  },
  c: () => {
    // ok: css.pack.nextjs.config-env-secret
    // ruleid: css.pack.nextjs.client-server-env
    const other = { env: { DB_TOKEN: process.env.DB_TOKEN } };
    return other;
  },
};

export const configShapes = {
  a: () => {
    // ruleid: css.pack.nextjs.config-env-secret, css.pack.nextjs.client-server-env
    module.exports = { env: { PAYMENT_TOKEN: process.env.PAYMENT_TOKEN } };
  },
  b: () => {
    // ok: css.pack.nextjs.config-env-secret
    // ruleid: css.pack.nextjs.client-server-env
    const nextConfig = { serverRuntimeConfig: { mailToken: process.env.MAIL_TOKEN }, env: { SITE: "x" } };
    return nextConfig;
  },
};
const module: any = {};

export function imageCases() {
  // ruleid: css.pack.nextjs.images-wildcard-host
  const a = { images: { remotePatterns: [{ protocol: "https", hostname: "**" }] } };
  // ruleid: css.pack.nextjs.images-wildcard-host
  const b = { images: { remotePatterns: [{ hostname: "*" }] } };
  // ok: css.pack.nextjs.images-wildcard-host
  const c = { images: { remotePatterns: [{ protocol: "https", hostname: "cdn.example.com" }] } };
  // ok: css.pack.nextjs.images-wildcard-host
  const d = { images: { remotePatterns: [{ hostname: "**.example.com" }] } };
  // ruleid: css.pack.nextjs.allow-svg-images
  const e = { images: { dangerouslyAllowSVG: true } };
  // ok: css.pack.nextjs.allow-svg-images
  const f = { images: { dangerouslyAllowSVG: true, contentSecurityPolicy: "default-src 'self'; script-src 'none'" } };
  // ok: css.pack.nextjs.allow-svg-images
  const g = { images: { dangerouslyAllowSVG: false } };
}

export function sourceMapCases() {
  // ruleid: css.pack.nextjs.browser-source-maps
  const a = { productionBrowserSourceMaps: true };
  // ok: css.pack.nextjs.browser-source-maps
  const b = { productionBrowserSourceMaps: false };
}

export function clientEnvCases() {
  // ruleid: css.pack.nextjs.client-server-env
  const a = process.env.STRIPE_SECRET_KEY;
  // ok: css.pack.nextjs.client-server-env
  const b = process.env.NEXT_PUBLIC_API_URL;
  // ok: css.pack.nextjs.client-server-env
  const c = process.env.NODE_ENV;
}

// ruleid: css.pack.nextjs.client-server-module
import { PrismaClient } from "@prisma/client";
// ruleid: css.pack.nextjs.client-server-module
import { readFile } from "node:fs";
// ok: css.pack.nextjs.client-server-module
import { useState } from "react";
// ok: css.pack.nextjs.client-server-module
import clsx from "clsx";

export async function filePathCases(req: any, ctx: any, formData: FormData, sp: any) {
  // ruleid: css.pack.nextjs.request-value-to-file
  fs.readFileSync(req.nextUrl.searchParams.get("file"));
  // ruleid: css.pack.nextjs.request-value-to-file
  fsp.readFile(path.join("/data", ctx.params.name));
  // ruleid: css.pack.nextjs.request-value-to-file
  fs.createReadStream(formData.get("path"));
  // ok: css.pack.nextjs.request-value-to-file
  fs.readFileSync(path.join("/data", path.basename(req.nextUrl.searchParams.get("file"))));
  // ok: css.pack.nextjs.request-value-to-file
  fs.readFileSync("/data/fixed.txt");
}

// ruleid: css.pack.nextjs.config-env-secret, css.pack.nextjs.client-server-env
export default { env: { ANALYTICS_API_KEY: process.env.ANALYTICS_API_KEY } };
