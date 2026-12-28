import path from "node:path";
import { fileURLToPath } from "node:url";
import cors from "cors";
import dotenv from "dotenv";
import express, {
  type Express,
  type NextFunction,
  type Request,
  type Response,
} from "express";
import helmet from "helmet";
import type { ApiErrorResponse } from "@fairswap/shared";
import {
  DEFAULT_NONCE_TTL_MS,
  NonceAuthManager,
  RpcOnChainDealVerifier,
  type OnChainDealVerifier,
} from "./auth.js";
import { HttpError } from "./errors.js";
import { createApiRouter } from "./routes.js";
import { FileStorage } from "./storage.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PACKAGE_ROOT = path.resolve(__dirname, "..");
const MONOREPO_ROOT = path.resolve(PACKAGE_ROOT, "../..");

dotenv.config({ path: path.join(PACKAGE_ROOT, ".env") });
dotenv.config({ path: path.join(MONOREPO_ROOT, ".env") });

export interface CreateServerAppOptions {
  storageDir?: string;
  maxBundleSizeMb?: number;
  nonceTtlMs?: number;
  now?: () => number;
  corsOrigin?: cors.CorsOptions["origin"];
  verifyOnChainDeal?: boolean;
  rpcUrl?: string;
  onChainVerifier?: OnChainDealVerifier | null;
}

export interface FairSwapServerContext {
  app: Express;
  storage: FileStorage;
  auth: NonceAuthManager;
  onChainVerifier: OnChainDealVerifier | null;
}

/**
 * Khởi tạo ứng dụng Express cho Off-chain Ciphertext Relay Server.
 * Tách riêng khỏi app.listen() để cả runtime thật, Supertest và E2E tests đều dùng chung.
 */
export function createServerContext(
  options: CreateServerAppOptions = {}
): FairSwapServerContext {
  const storageDir =
    options.storageDir ??
    process.env.STORAGE_DIR ??
    path.join(PACKAGE_ROOT, "storage");

  const envMaxMb = Number(process.env.MAX_BUNDLE_SIZE_MB);
  const maxBundleSizeMb =
    options.maxBundleSizeMb ??
    (Number.isFinite(envMaxMb) && envMaxMb > 0 ? envMaxMb : 20);

  const envTtlMs = Number(process.env.NONCE_TTL_MS);
  const nonceTtlMs =
    options.nonceTtlMs ??
    (Number.isFinite(envTtlMs) && envTtlMs > 0
      ? envTtlMs
      : DEFAULT_NONCE_TTL_MS);

  const verifyOnChainFlag =
    options.verifyOnChainDeal ??
    process.env.VERIFY_ONCHAIN_DEAL?.toLowerCase() === "true";

  const rpcUrl = options.rpcUrl ?? process.env.RPC_URL;

  const onChainVerifier: OnChainDealVerifier | null =
    options.onChainVerifier !== undefined
      ? options.onChainVerifier
      : verifyOnChainFlag && rpcUrl
        ? new RpcOnChainDealVerifier(rpcUrl)
        : null;

  const storage = new FileStorage(storageDir);
  const auth = new NonceAuthManager({
    ttlMs: nonceTtlMs,
    now: options.now,
  });

  const app = express();
  app.disable("x-powered-by");
  app.use(helmet());
  app.use(
    cors({
      origin: options.corsOrigin ?? process.env.CORS_ORIGIN ?? true,
    })
  );
  app.use(
    express.json({
      limit: `${maxBundleSizeMb}mb`,
    })
  );

  app.use(
    "/api",
    createApiRouter({
      storage,
      auth,
      onChainVerifier,
    })
  );

  // Route không tồn tại
  app.use((_req: Request, res: Response) => {
    const body: ApiErrorResponse = {
      error: "API route not found",
      code: "ROUTE_NOT_FOUND",
    };
    res.status(404).json(body);
  });

  // Global Error Handler chuẩn hóa theo ApiErrorResponse
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof HttpError) {
      res.status(err.statusCode).json(err.toJSON());
      return;
    }

    if (isPayloadTooLargeError(err)) {
      const body: ApiErrorResponse = {
        error: `Request body exceeds maximum size limit (${maxBundleSizeMb} MB)`,
        code: "PAYLOAD_TOO_LARGE",
      };
      res.status(413).json(body);
      return;
    }

    if (err instanceof SyntaxError && "body" in err) {
      const body: ApiErrorResponse = {
        error: "Malformed JSON in request body",
        code: "INVALID_JSON",
      };
      res.status(400).json(body);
      return;
    }

    console.error("[FairSwap Relay Server] Unhandled error:", err);
    const body: ApiErrorResponse = {
      error: "Internal server error",
      code: "INTERNAL_ERROR",
    };
    res.status(500).json(body);
  });

  return {
    app,
    storage,
    auth,
    onChainVerifier,
  };
}

export function createApp(options: CreateServerAppOptions = {}): Express {
  return createServerContext(options).app;
}

function isPayloadTooLargeError(err: unknown): boolean {
  if (typeof err !== "object" || err === null) {
    return false;
  }
  const candidate = err as {
    type?: string;
    status?: number;
    statusCode?: number;
  };
  return (
    candidate.type === "entity.too.large" ||
    candidate.status === 413 ||
    candidate.statusCode === 413
  );
}

export async function startServer(port?: number) {
  const resolvedPort = port ?? (Number(process.env.PORT) || 3001);
  const context = createServerContext();
  await context.storage.init();

  return new Promise<{
    port: number;
    close: () => Promise<void>;
  }>((resolve, reject) => {
    const server = context.app.listen(resolvedPort, () => {
      const addr = server.address();
      const boundPort =
        typeof addr === "object" && addr !== null ? addr.port : resolvedPort;
      console.log(
        `[FairSwap Relay Server] Listening on http://localhost:${boundPort}`
      );
      console.log(
        `[FairSwap Relay Server] Storage directory: ${context.storage.storageDir}`
      );
      resolve({
        port: boundPort,
        close: () =>
          new Promise<void>((closeResolve, closeReject) => {
            server.close((closeErr) =>
              closeErr ? closeReject(closeErr) : closeResolve()
            );
          }),
      });
    });

    server.on("error", reject);
  });
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectExecution) {
  startServer().catch((err) => {
    console.error("[FairSwap Relay Server] Failed to start:", err);
    process.exitCode = 1;
  });
}

export { FileStorage } from "./storage.js";
export {
  DEFAULT_NONCE_TTL_MS,
  NonceAuthManager,
  RpcOnChainDealVerifier,
  type OnChainDealVerifier,
} from "./auth.js";
export { HttpError } from "./errors.js";
export { createApiRouter } from "./routes.js";
