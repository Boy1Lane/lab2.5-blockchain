import {
  CHUNK_SIZE,
  type Address,
  type CiphertextBundle,
  type CreateListingRequest,
  type DownloadBundleRequest,
  type HexString,
  type UpdateListingDealRequest,
} from "@fairswap/shared";
import { ZeroAddress, ZeroHash, getAddress, isAddress } from "ethers";
import { z } from "zod";
import { HttpError } from "./errors.js";

/**
 * Chỉ chấp nhận UUID hoặc chuỗi alphanumeric/gạch ngang/gạch dưới dài 1..64 ký tự.
 * Chặn hoàn toàn path traversal (.., /, \, null byte).
 */
export const SAFE_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;

const BYTES32_HEX_REGEX = /^0x[0-9a-fA-F]{64}$/;
const EVEN_HEX_REGEX = /^0x(?:[0-9a-fA-F]{2})*$/;
const POSITIVE_UINT_DECIMAL_REGEX = /^[1-9][0-9]*$/;

export function assertSafeId(id: string, fieldName = "id"): string {
  if (!SAFE_ID_REGEX.test(id)) {
    throw new HttpError(
      400,
      "INVALID_ID_FORMAT",
      `Invalid ${fieldName}: only alphanumeric characters, '-' and '_' (1..64 chars) are allowed`
    );
  }
  return id;
}

export function normalizeEvmAddress(
  raw: string,
  fieldName = "address"
): Address {
  const trimmed = raw.trim();
  if (!isAddress(trimmed)) {
    throw new HttpError(
      400,
      "INVALID_ADDRESS",
      `Invalid EVM address for ${fieldName}`
    );
  }
  const checksummed = getAddress(trimmed);
  if (checksummed === ZeroAddress) {
    throw new HttpError(
      400,
      "ZERO_ADDRESS_NOT_ALLOWED",
      `${fieldName} must not be the zero address`
    );
  }
  return checksummed as Address;
}

export function computeExpectedTreeDimensions(fileSize: number): {
  numChunks: number;
  treeDepth: number;
} {
  const minChunks = Math.max(1, Math.ceil(fileSize / CHUNK_SIZE));
  let numChunks = 1;
  let treeDepth = 0;
  while (numChunks < minChunks) {
    numChunks *= 2;
    treeDepth += 1;
  }
  return { numChunks, treeDepth };
}

const evmAddressSchema = z
  .string()
  .trim()
  .refine((val) => isAddress(val), { message: "Invalid EVM address" })
  .transform((val) => getAddress(val) as Address)
  .refine((val) => val !== ZeroAddress, {
    message: "Zero address is not allowed",
  });

const bytes32HexSchema = z
  .string()
  .trim()
  .regex(BYTES32_HEX_REGEX, "Expected 32-byte 0x-prefixed hex string")
  .transform((val) => val.toLowerCase() as HexString);

const evenHexSchema = z
  .string()
  .trim()
  .regex(EVEN_HEX_REGEX, "Expected even-length 0x-prefixed hex string")
  .transform((val) => val.toLowerCase() as HexString);

const positiveWeiStringSchema = z
  .string()
  .trim()
  .regex(
    POSITIVE_UINT_DECIMAL_REGEX,
    "Expected positive integer Wei string (> 0)"
  );

export const ciphertextBundleSchema = z
  .object({
    version: z.literal(1),
    fileSize: z
      .number()
      .int()
      .positive()
      .max(100 * 1024 * 1024),
    numChunks: z.number().int().positive(),
    treeDepth: z.number().int().min(0).max(20),
    encryptedChunks: z.array(evenHexSchema).min(1),
    encryptedTree: z.array(bytes32HexSchema).min(2),
  })
  .superRefine((bundle, ctx) => {
    if ((bundle.numChunks & (bundle.numChunks - 1)) !== 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["numChunks"],
        message: "numChunks must be a power of 2",
      });
      return;
    }

    if (2 ** bundle.treeDepth !== bundle.numChunks) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["treeDepth"],
        message: "2^treeDepth must equal numChunks",
      });
    }

    const expectedDims = computeExpectedTreeDimensions(bundle.fileSize);
    if (
      bundle.numChunks !== expectedDims.numChunks ||
      bundle.treeDepth !== expectedDims.treeDepth
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["numChunks"],
        message: `numChunks (${bundle.numChunks}) and treeDepth (${bundle.treeDepth}) do not match fileSize (${bundle.fileSize})`,
      });
    }

    if (bundle.encryptedChunks.length !== bundle.numChunks) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["encryptedChunks"],
        message: `encryptedChunks length (${bundle.encryptedChunks.length}) must equal numChunks (${bundle.numChunks})`,
      });
    }

    if (bundle.encryptedTree.length !== 2 * bundle.numChunks) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["encryptedTree"],
        message: `encryptedTree length (${bundle.encryptedTree.length}) must equal 2 * numChunks (${2 * bundle.numChunks})`,
      });
    }

    if (
      bundle.encryptedTree.length > 0 &&
      bundle.encryptedTree[0].toLowerCase() !== ZeroHash.toLowerCase()
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["encryptedTree", 0],
        message: "encryptedTree[0] must be bytes32(0)",
      });
    }
  });

const wrappedUploadBundleSchema = z.object({
  bundle: ciphertextBundleSchema,
});

export function parseUploadBundlePayload(body: unknown): CiphertextBundle {
  if (
    body !== null &&
    typeof body === "object" &&
    "bundle" in (body as Record<string, unknown>)
  ) {
    return parseWithZod(wrappedUploadBundleSchema, body).bundle;
  }
  return parseWithZod(ciphertextBundleSchema, body);
}

export const createListingSchema = z
  .object({
    title: z.string().trim().min(1, "title is required").max(200),
    description: z.string().trim().max(2000).default(""),
    fileName: z.string().trim().min(1, "fileName is required").max(255),
    fileSize: z.number().int().positive(),
    expectedFileRoot: bytes32HexSchema,
    priceWei: positiveWeiStringSchema,
    sellerDepositWei: positiveWeiStringSchema,
    sellerAddress: evmAddressSchema,
    buyerAddress: evmAddressSchema,
    bundleId: z.string().trim().regex(SAFE_ID_REGEX, "Invalid bundleId format"),
    dealId: z.number().int().nonnegative().optional(),
    txHash: bytes32HexSchema.optional(),
    contractAddress: evmAddressSchema.optional(),
    chainId: z.number().int().positive().optional(),
  })
  .superRefine((data, ctx) => {
    if (data.sellerAddress.toLowerCase() === data.buyerAddress.toLowerCase()) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["buyerAddress"],
        message: "buyerAddress must be different from sellerAddress",
      });
    }
  });

export type ValidatedCreateListingRequest = CreateListingRequest & {
  txHash?: HexString;
};

export function parseCreateListingPayload(
  body: unknown
): ValidatedCreateListingRequest {
  return parseWithZod(createListingSchema, body);
}

export const updateListingDealSchema = z.object({
  dealId: z.number().int().nonnegative(),
  txHash: bytes32HexSchema,
  contractAddress: evmAddressSchema,
  chainId: z.number().int().positive(),
});

export function parseUpdateListingDealPayload(
  body: unknown
): UpdateListingDealRequest {
  return parseWithZod(updateListingDealSchema, body);
}

export const downloadBundleSchema = z.object({
  address: evmAddressSchema,
  signature: z
    .string()
    .trim()
    .min(1, "signature is required")
    .transform((val) => val as HexString),
  nonce: z.string().trim().min(1, "nonce is required").max(128),
});

export function parseDownloadBundlePayload(
  body: unknown
): DownloadBundleRequest {
  return parseWithZod(downloadBundleSchema, body);
}

function parseWithZod<T>(
  schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  input: unknown
): T {
  const result = schema.safeParse(input);
  if (!result.success) {
    const details = result.error.issues
      .map((issue) => {
        const field = issue.path.length > 0 ? `${issue.path.join(".")}: ` : "";
        return `${field}${issue.message}`;
      })
      .join("; ");
    throw new HttpError(400, "VALIDATION_ERROR", details || "Invalid request");
  }
  return result.data;
}
