import { httpRouter } from "convex/server";
import { httpAction } from "./_generated/server";
import { internal } from "./_generated/api";
import { verifyOnePaySecureHash } from "./onepay";

const http = httpRouter();

async function verifyHmacSha256(
  secret: string,
  payload: string,
  signatureHex: string
): Promise<boolean> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  const expectedHex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  if (expectedHex.length !== signatureHex.length) return false;
  let diff = 0;
  for (let i = 0; i < expectedHex.length; i++) {
    diff |= expectedHex.charCodeAt(i) ^ signatureHex.charCodeAt(i);
  }
  return diff === 0;
}

http.route({
  path: "/health",
  method: "GET",
  handler: httpAction(async () => {
    return new Response(
      JSON.stringify({ ok: true, service: "columbo-beach-club-convex" }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
        },
      }
    );
  }),
});

function constantTimeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function extractOrderCodeFromMemo(memo: string): string | null {
  const upper = memo.toUpperCase();
  const hyphenated = upper.match(/CLB-\d{10,16}-[A-F0-9]{6,12}/);
  if (hyphenated) return hyphenated[0];
  const compact = upper.match(/CLB(\d{13})([A-F0-9]{8})/);
  if (compact) return `CLB-${compact[1]}-${compact[2]}`;
  return null;
}

http.route({
  path: "/webhooks/payment-ipn",
  method: "POST",
  handler: httpAction(async (ctx, request) => {
    const rawBody = await request.text();
    const secret = (process.env.PAYMENT_WEBHOOK_SECRET || "").trim();
    const sepayApiKey = (process.env.SEPAY_WEBHOOK_API_KEY || "").trim();

    // Fail-closed: refuse webhook processing until at least one webhook secret is configured
    if (!secret && !sepayApiKey) {
      return new Response(
        JSON.stringify({ error: "WEBHOOK_SECRET_NOT_CONFIGURED" }),
        {
          status: 503,
          headers: { "Content-Type": "application/json" },
        }
      );
    }

    const authHeader = (request.headers.get("authorization") || "").trim();
    const isSepayApikeyMode =
      Boolean(sepayApiKey) && /^Apikey\s+/i.test(authHeader);

    if (isSepayApikeyMode) {
      const providedKey = authHeader.replace(/^Apikey\s+/i, "").trim();
      if (!providedKey || !constantTimeEqualStr(providedKey, sepayApiKey)) {
        return new Response(JSON.stringify({ error: "INVALID_API_KEY" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
    } else {
      if (!secret) {
        return new Response(JSON.stringify({ error: "INVALID_SIGNATURE" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      const signature = (
        request.headers.get("x-columbo-signature") || ""
      )
        .trim()
        .toLowerCase();
      if (!signature || !/^[0-9a-f]{64}$/.test(signature)) {
        return new Response(JSON.stringify({ error: "INVALID_SIGNATURE" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }

      // Optional/enforced timestamp replay window (±5 minutes)
      const tsHeader = (request.headers.get("x-columbo-timestamp") || "").trim();
      const requireTs = process.env.WEBHOOK_REQUIRE_TIMESTAMP === "true";
      if (requireTs && !tsHeader) {
        return new Response(JSON.stringify({ error: "MISSING_TIMESTAMP" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      let signingInput = rawBody;
      if (tsHeader) {
        const tsNum = Number(tsHeader);
        const tsMs = tsNum > 1e12 ? tsNum : tsNum * 1000;
        if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > 5 * 60 * 1000) {
          return new Response(JSON.stringify({ error: "TIMESTAMP_EXPIRED" }), {
            status: 401,
            headers: { "Content-Type": "application/json" },
          });
        }
        signingInput = `${tsHeader}.${rawBody}`;
      }

      const valid = await verifyHmacSha256(secret, signingInput, signature);
      if (!valid) {
        return new Response(JSON.stringify({ error: "INVALID_SIGNATURE" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
    }

    let payload: {
      orderCode?: string;
      gatewayTxnRef?: string;
      status?: string;
      amount?: number;
      paidAmount?: number;
      transferType?: string;
      transferAmount?: number;
      content?: string;
      description?: string;
      referenceCode?: string;
      id?: string | number;
    };
    try {
      payload = JSON.parse(rawBody);
    } catch {
      return new Response(JSON.stringify({ error: "INVALID_JSON" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    }

    // Native SePay bank transfer IPN payload handling
    if (isSepayApikeyMode || payload.transferType !== undefined) {
      if (String(payload.transferType || "").toLowerCase() !== "in") {
        return new Response(
          JSON.stringify({ received: true, skipped: true, reason: "NOT_INCOMING_TRANSFER" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      const memo = String(payload.content || payload.description || "");
      const matchedCode = payload.orderCode || extractOrderCodeFromMemo(memo);
      const numericAmount = Number(payload.transferAmount ?? payload.amount ?? payload.paidAmount);
      if (!matchedCode || !Number.isFinite(numericAmount) || numericAmount <= 0) {
        return new Response(
          JSON.stringify({ received: true, skipped: true, reason: "NO_MATCHING_ORDER_CODE" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      const txnRef =
        String(payload.referenceCode || payload.gatewayTxnRef || "").trim() ||
        (payload.id != null ? `SEPAY-${payload.id}` : `SEPAY-${Date.now()}`);
      const result = await ctx.runMutation(internal.bookings.markOrderPaid, {
        orderCode: matchedCode,
        gatewayTxnRef: txnRef,
        paidAmount: numericAmount,
        source: "webhook:sepay-bank-ipn",
      });
      return new Response(
        JSON.stringify({ received: true, orderCode: matchedCode, result }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    if (!payload.orderCode) {
      return new Response(JSON.stringify({ error: "MISSING_ORDER_CODE" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    }

    let result: unknown = { skipped: true };
    if (payload.status === "PAID" || payload.status === "SUCCESS") {
      const rawAmount = payload.paidAmount ?? payload.amount;
      const numericAmount =
        typeof rawAmount === "number" && Number.isFinite(rawAmount)
          ? rawAmount
          : undefined;
      result = await ctx.runMutation(internal.bookings.markOrderPaid, {
        orderCode: payload.orderCode,
        gatewayTxnRef: payload.gatewayTxnRef,
        paidAmount: numericAmount,
        source: "webhook:payment-ipn",
      });
    }

    return new Response(
      JSON.stringify({ received: true, orderCode: payload.orderCode, result }),
      {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }
    );
  }),
});

// ============================================================================
// ONEPAY VIETNAM IPN WEBHOOK (GET & POST — OFFICIAL HMAC-SHA256 SPEC)
// ============================================================================
const handleOnePayIpn = httpAction(async (ctx, request) => {
  const merchantId = (process.env.ONEPAY_MERCHANT_ID || "").trim();
  const hashSecret = (process.env.ONEPAY_HASH_SECRET || "").trim();

  if (!merchantId || !hashSecret) {
    return new Response("responsecode=0&desc=onepay-not-configured", {
      status: 503,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const params: Record<string, string> = {};
  const url = new URL(request.url);
  url.searchParams.forEach((val, key) => {
    params[key] = val;
  });

  if (request.method === "POST") {
    const bodyText = await request.text();
    const formParams = new URLSearchParams(bodyText);
    formParams.forEach((val, key) => {
      params[key] = val;
    });
  }

  const sigValid = await verifyOnePaySecureHash(params, hashSecret);
  if (!sigValid) {
    return new Response("responsecode=0&desc=invalid-signature", {
      status: 401,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const providedMerchant = (params.vpc_Merchant || "").trim();
  if (!constantTimeEqualStr(providedMerchant, merchantId)) {
    return new Response("responsecode=0&desc=merchant-mismatch", {
      status: 401,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const orderCode = (params.vpc_MerchTxnRef || params.vpc_OrderInfo || "").trim();
  const responseCode = (params.vpc_TxnResponseCode || "").trim();
  const txnNo = (params.vpc_TransactionNo || `OP-${Date.now()}`).trim();
  const rawAmt = Number(params.vpc_Amount || "0");
  const paidVnd = Number.isFinite(rawAmt) ? Math.round(rawAmt / 100) : 0;

  if (!orderCode) {
    return new Response("responsecode=0&desc=missing-order-code", {
      status: 400,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (responseCode === "0" && paidVnd > 0) {
    await ctx.runMutation(internal.bookings.markOrderPaid, {
      orderCode,
      gatewayTxnRef: `ONEPAY-${txnNo}`,
      paidAmount: paidVnd,
      source: "webhook:onepay-ipn",
      forceGatewayConfirm: true,
    });
  }

  return new Response("responsecode=1&desc=confirm-success", {
    status: 200,
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
});

http.route({
  path: "/webhooks/onepay-ipn",
  method: "GET",
  handler: handleOnePayIpn,
});

http.route({
  path: "/webhooks/onepay-ipn",
  method: "POST",
  handler: handleOnePayIpn,
});

export default http;
