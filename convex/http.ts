import { httpRouter } from "convex/server";
import { httpAction } from "./_generated/server";
import { internal } from "./_generated/api";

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

http.route({
  path: "/webhooks/payment-ipn",
  method: "POST",
  handler: httpAction(async (ctx, request) => {
    const rawBody = await request.text();
    const secret = process.env.PAYMENT_WEBHOOK_SECRET;

    // Fail-closed: refuse webhook processing until secret is configured on Convex
    if (!secret || !secret.trim()) {
      return new Response(
        JSON.stringify({ error: "WEBHOOK_SECRET_NOT_CONFIGURED" }),
        {
          status: 503,
          headers: { "Content-Type": "application/json" },
        }
      );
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

    let payload: {
      orderCode?: string;
      gatewayTxnRef?: string;
      status?: string;
      amount?: number;
      paidAmount?: number;
    };
    try {
      payload = JSON.parse(rawBody);
    } catch {
      return new Response(JSON.stringify({ error: "INVALID_JSON" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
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

export default http;
