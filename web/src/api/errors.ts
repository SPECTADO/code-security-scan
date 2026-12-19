import type { ApiErrorBody, ErrorCode, FieldError } from "./types";

/** Errors produced by the client itself, never by the server. */
export type ClientErrorCode =
  | "connection_lost"
  | "timeout"
  | "network_error"
  | "unexpected_response";

export type AnyErrorCode = ErrorCode | ClientErrorCode;

/** One error type for REST and WebSocket failures. UI code switches on `code` only. */
export class ApiError extends Error {
  readonly code: AnyErrorCode;
  readonly status: number | null;
  readonly fields: FieldError[];
  readonly retryAfterSeconds: number | null;
  readonly requestId: string | null;

  constructor(
    code: AnyErrorCode,
    opts: { status?: number | null; body?: ApiErrorBody | null; message?: string } = {},
  ) {
    super(opts.body?.message ?? opts.message ?? code);
    this.name = "ApiError";
    this.code = code;
    this.status = opts.status ?? null;
    this.fields = opts.body?.fields ?? [];
    this.retryAfterSeconds = opts.body?.retry_after_seconds ?? null;
    this.requestId = opts.body?.request_id ?? null;
  }

  static fromBody(body: ApiErrorBody, status: number | null = null): ApiError {
    return new ApiError(body.code, { status, body });
  }

  fieldReason(field: string): string | undefined {
    return this.fields.find((f) => f.field === field)?.reason;
  }
}

export function isApiError(e: unknown): e is ApiError {
  return e instanceof ApiError;
}

export function errorCode(e: unknown): AnyErrorCode {
  return isApiError(e) ? e.code : "unexpected_response";
}
