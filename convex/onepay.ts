import {
  action,
  internalMutation,
  internalQuery,
} from "./_generated/server";
import { internal } from "./_generated/api";
import { v, ConvexError } from "convex/values";

// ============================================================================
// ONEPAY VIETNAM VPC GATEWAY (v2 — HMAC-SHA256 SECURE HASH)
// ============================================================================
// Ready for immediate live activation once Merchant credentials are added to
// Convex Environment Variables:
//   - ONEPAY_MERCHANT_ID   (e.g. "COLUMBOBEACH")
//   - ONEPAY_ACCESS_CODE   (e.g. "6BEB2546")
//   - ONEPAY_HASH_SECRET   (32-char / 64-char hex key provided by OnePay)
//   - ONEPAY_PAY_URL       (optional; defaults to MTF sandbox https://mtf.onepay.vn/paygate/vpcpay.op;
//                           set https://onepay.vn/paygate/vpcpay.op for production)
//   - SITE_PUBLIC_URL      (optional; e.g. "https://columbo-beach-club.pages.dev")
//   - CONVEX_SITE_URL      (Convex auto-provided for IPN CallbackURL)
// ============================================================================

const DEFAULT_ONEPAY_SANDBOX_URL = "https://mtf.onepay.vn/paygate/vpcpay.op";
const ONEPAY_LIVE_HOLD_TTL_MS = 15 * 60 * 1000; // 15-min payment window on live OnePay redirect

const ALLOWED_RETURN_HOSTS = new Set([
  "columbo-beach-club.pages.dev",
  "columbo-beach-club.vkthusk313.workers.dev",
  "localhost",
  "127.0.0.1",
]);

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/\s+/g, "");
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new ConvexError("INVALID_ONEPAY_HASH_SECRET");
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Official OnePay VPC v2 HMAC-SHA256 signing specification:
 * 1. Keep only keys starting with `vpc_` or `user_` with non-empty values
 * 2. Exclude `vpc_SecureHash` and `vpc_SecureHashType`
 * 3. Sort keys ASCII ascending
 * 4. Join as `key=value&key2=value2` (raw unencoded values per OnePay VPC spec)
 * 5. Compute HMAC-SHA256 using hex-decoded ONEPAY_HASH_SECRET, output UPPERCASE hex.
 */
export async function computeOnePaySecureHash(
  params: Record<string, string>,
  hashSecretHex: string
): Promise<string> {
  const sortedKeys = Object.keys(params)
    .filter((k) => {
      if (k === "vpc_SecureHash" || k === "vpc_SecureHashType") return false;
      if (!k.startsWith("vpc_") && !k.startsWith("user_")) return false;
      const val = params[k];
      return typeof val === "string" && val.length > 0;
    })
    .sort();

  const hashInput = sortedKeys.map((k) => `${k}=${params[k]}`).join("&");
  const keyBytes = hexToBytes(hashSecretHex);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    new TextEncoder().encode(hashInput)
  );
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

export async function verifyOnePaySecureHash(
  params: Record<string, string>,
  hashSecretHex: string
): Promise<boolean> {
  const provided = (params.vpc_SecureHash || "").trim().toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(provided)) return false;
  const expected = await computeOnePaySecureHash(params, hashSecretHex);
  return constantTimeEqual(expected, provided);
}

function resolveTrustedReturnBase(requestedOrigin?: string): string {
  const envSite = (process.env.SITE_PUBLIC_URL || "").trim().replace(/\/+$/, "");
  if (requestedOrigin) {
    try {
      const u = new URL(requestedOrigin);
      const host = u.hostname.toLowerCase();
      const isHttps = u.protocol === "https:";
      const isLocal = (host === "localhost" || host === "127.0.0.1") && u.protocol === "http:";
      if ((isHttps || isLocal) && (ALLOWED_RETURN_HOSTS.has(host) || (envSite && u.origin === new URL(envSite).origin))) {
        return u.origin;
      }
    } catch {
      // ignore invalid origin
    }
  }
  return envSite || "https://columbo-beach-club.pages.dev";
}

function getOnePayEnvConfig() {
  const merchantId = (process.env.ONEPAY_MERCHANT_ID || "").trim();
  const accessCode = (process.env.ONEPAY_ACCESS_CODE || "").trim();
  const hashSecret = (process.env.ONEPAY_HASH_SECRET || "").trim();
  const payUrl = (process.env.ONEPAY_PAY_URL || DEFAULT_ONEPAY_SANDBOX_URL).trim();
  const configured = Boolean(merchantId && accessCode && hashSecret);
  return { configured, merchantId, accessCode, hashSecret, payUrl };
}

export const getOrderForOnePayInternal = internalQuery({
  args: {
    orderCode: v.string(),
    orderSecret: v.string(),
  },
  handler: async (ctx, { orderCode, orderSecret }) => {
    const cleanCode = orderCode.trim();
    const cleanSecret = orderSecret.trim();
    if (!cleanCode || !cleanSecret) return null;
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", cleanCode))
      .unique();
    if (!order || !order.orderSecret) return null;
    if (!constantTimeEqual(cleanSecret, order.orderSecret)) return null;
    return {
      orderCode: order.orderCode,
      date: order.date,
      timeFrame: order.timeFrame,
      timeFrames: order.timeFrames,
      arrivalTime: order.arrivalTime,
      tableCodes: order.tableCodes,
      guestName: order.guestName,
      guestEmail: order.guestEmail,
      guestPhone: order.guestPhone,
      payableAmount: order.payableAmount,
      status: order.status,
      paymentChannel: order.paymentChannel,
      createdAt: order._creationTime,
    };
  },
});

export const recordOnePaySessionInternal = internalMutation({
  args: {
    orderCode: v.string(),
    paymentChannel: v.string(),
    onepayTxnRef: v.string(),
    applyLiveHoldTtl: v.boolean(),
  },
  handler: async (ctx, { orderCode, paymentChannel, onepayTxnRef, applyLiveHoldTtl }) => {
    const now = Date.now();
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (!order || order.status !== "PENDING") return { ok: false };

    const nextHoldUntil = applyLiveHoldTtl ? now + ONEPAY_LIVE_HOLD_TTL_MS : order.holdUntil;
    await ctx.db.patch(order._id, {
      paymentChannel,
      onepayTxnRef,
      holdUntil: nextHoldUntil,
    });

    if (applyLiveHoldTtl) {
      const locks = await ctx.db
        .query("tableLocks")
        .withIndex("by_order", (q) => q.eq("orderCode", orderCode))
        .collect();
      for (const lk of locks) {
        if (lk.status === "holding") {
          await ctx.db.patch(lk._id, { holdUntil: nextHoldUntil });
        }
      }
      await ctx.scheduler.runAfter(
        ONEPAY_LIVE_HOLD_TTL_MS,
        internal.bookings.releaseExpiredOrder,
        { orderCode }
      );
    }

    await ctx.db.insert("bookingAuditLogs", {
      action: applyLiveHoldTtl ? "ONEPAY_LIVE_SESSION_CREATED" : "ONEPAY_SANDBOX_SESSION_CREATED",
      orderCode,
      date: order.date,
      actor: `guest:${order.guestEmail}`,
      details: `channel=${paymentChannel}; txnRef=${onepayTxnRef}; amount=${order.payableAmount}`,
      createdAt: now,
    });

    return { ok: true, holdUntil: nextHoldUntil };
  },
});

export const getOrderByCodeInternal = internalQuery({
  args: { orderCode: v.string() },
  handler: async (ctx, { orderCode }) => {
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode.trim()))
      .unique();
    if (!order) return null;
    return {
      orderCode: order.orderCode,
      date: order.date,
      timeFrame: order.timeFrame,
      timeFrames: order.timeFrames,
      arrivalTime: order.arrivalTime,
      tableCodes: order.tableCodes,
      guestName: order.guestName,
      payableAmount: order.payableAmount,
      status: order.status,
      createdAt: order._creationTime,
    };
  },
});

/**
 * Tạo URL thanh toán OnePay đã ký HMAC-SHA256 cho đơn hàng vừa tạo.
 * - Khi đã cấu hình ONEPAY_MERCHANT_ID / ONEPAY_ACCESS_CODE / ONEPAY_HASH_SECRET:
 *   trả về `mode: "live"` cùng `paymentUrl` chuyển thẳng sang cổng OnePay.
 * - Khi chưa cấu hình thông tin merchant OnePay:
 *   trả về `mode: "sandbox"` để hiển thị màn hình mô phỏng OnePay (không tự đánh dấu PAID giả).
 */
export const createOnePayPaymentUrl = action({
  args: {
    orderCode: v.string(),
    orderSecret: v.string(),
    paymentChannel: v.union(
      v.literal("onepay_intl"),
      v.literal("onepay_domestic"),
      v.literal("onepay_qr")
    ),
    locale: v.optional(v.union(v.literal("vn"), v.literal("en"))),
    returnOrigin: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { orderCode, orderSecret, paymentChannel, locale, returnOrigin }
  ): Promise<{
    mode: "live" | "sandbox";
    paymentUrl: string | null;
    txnRef: string;
    orderCode: string;
    payableAmount: number;
    paymentChannel: string;
    gatewayDisplayUrl: string;
  }> => {
    const order = await ctx.runQuery(internal.onepay.getOrderForOnePayInternal, {
      orderCode,
      orderSecret,
    });
    if (!order) throw new ConvexError("UNAUTHORIZED");
    if (order.status === "PAID") {
      throw new ConvexError("ORDER_ALREADY_PAID");
    }
    if (order.status !== "PENDING") {
      throw new ConvexError("ORDER_NOT_PENDING");
    }

    const env = getOnePayEnvConfig();
    const txnRef = order.orderCode;
    const returnBase = resolveTrustedReturnBase(returnOrigin);
    const returnUrl = `${returnBase}/?onepay_return=1`;

    await ctx.runMutation(internal.onepay.recordOnePaySessionInternal, {
      orderCode: order.orderCode,
      paymentChannel,
      onepayTxnRef: txnRef,
      applyLiveHoldTtl: env.configured,
    });

    if (!env.configured) {
      return {
        mode: "sandbox",
        paymentUrl: null,
        txnRef,
        orderCode: order.orderCode,
        payableAmount: order.payableAmount,
        paymentChannel,
        gatewayDisplayUrl: DEFAULT_ONEPAY_SANDBOX_URL,
      };
    }

    const cardListMap: Record<string, string> = {
      onepay_intl: "INTERNATIONAL",
      onepay_domestic: "DOMESTIC",
      onepay_qr: "QR",
    };

    const convexSiteUrl = (process.env.CONVEX_SITE_URL || "").trim().replace(/\/+$/, "");
    const vpcParams: Record<string, string> = {
      vpc_Version: "2",
      vpc_Currency: "VND",
      vpc_Command: "pay",
      vpc_AccessCode: env.accessCode,
      vpc_Merchant: env.merchantId,
      vpc_Locale: locale === "en" ? "en" : "vn",
      vpc_ReturnURL: returnUrl,
      vpc_MerchTxnRef: txnRef,
      vpc_OrderInfo: order.orderCode,
      vpc_Amount: String(Math.round(order.payableAmount * 100)),
      vpc_CardList: cardListMap[paymentChannel] || "INTERNATIONAL",
      vpc_Customer_Email: order.guestEmail.slice(0, 120),
      vpc_Customer_Phone: order.guestPhone.replace(/\s+/g, "").slice(0, 24),
      Title: "Columbo Beach Club Booking",
      AgainLink: returnBase,
    };
    if (convexSiteUrl) {
      vpcParams.vpc_CallbackURL = `${convexSiteUrl}/webhooks/onepay-ipn`;
    }

    const secureHash = await computeOnePaySecureHash(vpcParams, env.hashSecret);
    const qs = new URLSearchParams({ ...vpcParams, vpc_SecureHash: secureHash });
    const paymentUrl = `${env.payUrl}?${qs.toString()}`;

    return {
      mode: "live",
      paymentUrl,
      txnRef,
      orderCode: order.orderCode,
      payableAmount: order.payableAmount,
      paymentChannel,
      gatewayDisplayUrl: env.payUrl,
    };
  },
});

/**
 * Xác thực kết quả trả về từ OnePay (`vpc_ReturnURL`) phía server bằng HMAC-SHA256.
 * Không bao giờ tin tham số query trên trình duyệt nếu chữ ký `vpc_SecureHash` sai!
 */
export const verifyOnePayReturn = action({
  args: {
    params: v.record(v.string(), v.string()),
  },
  handler: async (
    ctx,
    { params }
  ): Promise<{
    verified: boolean;
    paid: boolean;
    orderCode?: string;
    responseCode?: string;
    reason?: string;
    order?: {
      orderCode: string;
      date: string;
      timeFrame?: string;
      timeFrames?: string[];
      arrivalTime?: string;
      tableCodes: string[];
      guestName: string;
      payableAmount: number;
      status: string;
      createdAt: number;
    } | null;
  }> => {
    const env = getOnePayEnvConfig();
    if (!env.configured) {
      return { verified: false, paid: false, reason: "ONEPAY_NOT_CONFIGURED" };
    }

    const sigOk = await verifyOnePaySecureHash(params, env.hashSecret);
    if (!sigOk) {
      return { verified: false, paid: false, reason: "INVALID_SECURE_HASH" };
    }

    const merchant = (params.vpc_Merchant || "").trim();
    if (!constantTimeEqual(merchant, env.merchantId)) {
      return { verified: false, paid: false, reason: "MERCHANT_MISMATCH" };
    }

    const orderCode = (params.vpc_MerchTxnRef || params.vpc_OrderInfo || "").trim();
    const responseCode = (params.vpc_TxnResponseCode || "").trim();
    const rawAmount = Number(params.vpc_Amount || "0");
    const paidVnd = Number.isFinite(rawAmount) ? Math.round(rawAmount / 100) : 0;
    const txnNo = (params.vpc_TransactionNo || `OP-${Date.now()}`).trim();

    if (!orderCode) {
      return { verified: true, paid: false, responseCode, reason: "MISSING_ORDER_CODE" };
    }

    const order = await ctx.runQuery(internal.onepay.getOrderByCodeInternal, { orderCode });
    if (!order) {
      return { verified: true, paid: false, orderCode, responseCode, reason: "ORDER_NOT_FOUND" };
    }

    if (responseCode !== "0") {
      return {
        verified: true,
        paid: false,
        orderCode,
        responseCode,
        reason: `ONEPAY_CODE_${responseCode || "UNKNOWN"}`,
        order,
      };
    }

    if (paidVnd < order.payableAmount) {
      return {
        verified: true,
        paid: false,
        orderCode,
        responseCode,
        reason: "AMOUNT_MISMATCH",
        order,
      };
    }

    const markRes = (await ctx.runMutation(internal.bookings.markOrderPaid, {
      orderCode,
      gatewayTxnRef: `ONEPAY-${txnNo}`,
      paidAmount: paidVnd,
      source: "onepay:return-verified",
      forceGatewayConfirm: true,
    })) as { ok?: boolean; autoConfirmed?: boolean; reason?: string };

    const refreshed = await ctx.runQuery(internal.onepay.getOrderByCodeInternal, { orderCode });
    return {
      verified: true,
      paid: Boolean(markRes?.ok && refreshed?.status === "PAID"),
      orderCode,
      responseCode,
      reason: markRes?.reason,
      order: refreshed,
    };
  },
});
