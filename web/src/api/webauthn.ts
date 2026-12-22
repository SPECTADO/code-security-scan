// WebAuthn helpers: the server sends options with base64url binary fields
// (`{"publicKey": {...}}`, webauthn-rs JSON) and expects the credential back in the same encoding.

import { trimEndChar } from "@/lib/text";

export function b64urlToBuffer(s: string): ArrayBuffer {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function bufferToB64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buf instanceof ArrayBuffer
      ? new Uint8Array(buf)
      : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return trimEndChar(btoa(bin).replace(/\+/g, "-").replace(/\//g, "_"), "=");
}

/** Passkeys need a secure context (HTTPS, or `localhost`) and browser support. */
export function passkeysAvailable(): boolean {
  return (
    typeof window !== "undefined" &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential === "function"
  );
}

export async function conditionalMediationAvailable(): Promise<boolean> {
  if (!passkeysAvailable()) return false;
  const pkc = window.PublicKeyCredential as unknown as {
    isConditionalMediationAvailable?: () => Promise<boolean>;
  };
  try {
    return (await pkc.isConditionalMediationAvailable?.()) ?? false;
  } catch {
    return false;
  }
}

interface JsonDescriptor {
  id: string;
  type: string;
  transports?: string[];
}

function requestOptionsFromJson(options: unknown): PublicKeyCredentialRequestOptions {
  const pk = (options as { publicKey: Record<string, unknown> }).publicKey;
  const allow = (pk.allowCredentials as JsonDescriptor[] | undefined)?.map((c) => ({
    ...c,
    type: "public-key" as const,
    id: b64urlToBuffer(c.id),
    transports: c.transports as AuthenticatorTransport[] | undefined,
  }));
  return {
    ...(pk as object),
    challenge: b64urlToBuffer(pk.challenge as string),
    allowCredentials: allow,
  } as PublicKeyCredentialRequestOptions;
}

function creationOptionsFromJson(options: unknown): PublicKeyCredentialCreationOptions {
  const pk = (options as { publicKey: Record<string, unknown> }).publicKey;
  const user = pk.user as { id: string; name: string; displayName: string };
  const exclude = (pk.excludeCredentials as JsonDescriptor[] | undefined)?.map((c) => ({
    ...c,
    type: "public-key" as const,
    id: b64urlToBuffer(c.id),
    transports: c.transports as AuthenticatorTransport[] | undefined,
  }));
  return {
    ...(pk as object),
    challenge: b64urlToBuffer(pk.challenge as string),
    user: { ...user, id: b64urlToBuffer(user.id) },
    excludeCredentials: exclude,
  } as PublicKeyCredentialCreationOptions;
}

function assertionToJson(cred: PublicKeyCredential): unknown {
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bufferToB64url(cred.rawId),
    type: cred.type,
    extensions: cred.getClientExtensionResults(),
    response: {
      authenticatorData: bufferToB64url(r.authenticatorData),
      clientDataJSON: bufferToB64url(r.clientDataJSON),
      signature: bufferToB64url(r.signature),
      userHandle: r.userHandle ? bufferToB64url(r.userHandle) : null,
    },
  };
}

function attestationToJson(cred: PublicKeyCredential): unknown {
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: bufferToB64url(cred.rawId),
    type: cred.type,
    extensions: cred.getClientExtensionResults(),
    response: {
      attestationObject: bufferToB64url(r.attestationObject),
      clientDataJSON: bufferToB64url(r.clientDataJSON),
      transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
    },
  };
}

export class PasskeyCancelled extends Error {
  constructor() {
    super("cancelled");
    this.name = "PasskeyCancelled";
  }
}

/** Runs `navigator.credentials.get` with server options; returns the JSON credential. */
export async function getAssertion(
  options: unknown,
  opts: { conditional?: boolean; signal?: AbortSignal } = {},
): Promise<unknown> {
  try {
    const cred = (await navigator.credentials.get({
      publicKey: requestOptionsFromJson(options),
      mediation: opts.conditional ? ("conditional" as CredentialMediationRequirement) : undefined,
      signal: opts.signal,
    })) as PublicKeyCredential | null;
    if (!cred) throw new PasskeyCancelled();
    return assertionToJson(cred);
  } catch (e) {
    if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError"))
      throw new PasskeyCancelled();
    throw e;
  }
}

export async function createCredential(options: unknown): Promise<unknown> {
  try {
    const cred = (await navigator.credentials.create({
      publicKey: creationOptionsFromJson(options),
    })) as PublicKeyCredential | null;
    if (!cred) throw new PasskeyCancelled();
    return attestationToJson(cred);
  } catch (e) {
    if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError"))
      throw new PasskeyCancelled();
    throw e;
  }
}
