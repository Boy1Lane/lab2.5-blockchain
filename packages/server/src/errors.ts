import type { ApiErrorResponse } from "@fairswap/shared";

/**
 * Lỗi HTTP có cấu trúc chuẩn hóa theo ApiErrorResponse trong @fairswap/shared.
 */
export class HttpError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = "HttpError";
    this.statusCode = statusCode;
    this.code = code;
  }

  toJSON(): ApiErrorResponse {
    return {
      error: this.message,
      code: this.code,
    };
  }
}
