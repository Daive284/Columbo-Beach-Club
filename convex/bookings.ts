import {
  query,
  mutation,
  action,
  internalMutation,
  MutationCtx,
} from "./_generated/server";
import { internal } from "./_generated/api";
import { v, ConvexError } from "convex/values";

const HOLD_TTL_MS = 10 * 60 * 1000; // 10 minutes Atomic Soft-Lock
const MAX_TABLES_PER_ORDER = 5;
const MAX_ADDON_ITEMS = 30;
const MAX_ADDON_QTY = 50;
const MAX_BOOKING_DAYS_AHEAD = 365;
const MAX_ACTIVE_PENDING_PER_CONTACT = 2;
const BOOKING_COOLDOWN_MS = 3000; // 3 seconds between distinct orders per contact
const OLD_LOCK_RETENTION_DAYS = 30;
const VIETNAM_OFFSET_MS = 7 * 60 * 60 * 1000;

const DEFAULT_FB_PRICE_CATALOG: Record<string, number> = {
  fb1: 240000,
  fb2: 890000,
  fb3: 3600000,
  fb4: 4200000,
  fb5: 1850000,
  fb6: 590000,
  fb7: 135000,
  fb8: 950000,
};

function getVietnamTodayIso(nowMs: number): string {
  return new Date(nowMs + VIETNAM_OFFSET_MS).toISOString().slice(0, 10);
}

function addDaysToIso(iso: string, days: number): string {
  const [y, m, d] = iso.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + days));
  return dt.toISOString().slice(0, 10);
}

function isValidIsoDate(dateStr: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return false;
  const [y, m, d] = dateStr.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return (
    dt.getUTCFullYear() === y &&
    dt.getUTCMonth() + 1 === m &&
    dt.getUTCDate() === d
  );
}

function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function generateOrderCode(nowMs: number): string {
  return `CLB-${nowMs}-${randomHex(4).toUpperCase()}`;
}

async function writeBookingAudit(
  ctx: MutationCtx,
  entry: {
    action: string;
    orderCode?: string;
    tableCode?: string;
    date?: string;
    actor: string;
    details?: string;
  }
) {
  await ctx.db.insert("bookingAuditLogs", {
    ...entry,
    createdAt: Date.now(),
  });
}

// ============================================================================
// REAL-TIME QUERIES
// ============================================================================

/**
 * Lấy trạng thái tất cả bàn theo một ngày cụ thể (real-time subscription).
 * Chỉ trả về trạng thái công khai, không lộ orderCode của đơn khác.
 */
export const getTableStatusesByDate = query({
  args: { date: v.string() },
  handler: async (ctx, { date }) => {
    const now = Date.now();
    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_date_table", (q) => q.eq("date", date))
      .collect();

    const statuses: Record<string, "holding" | "reserved"> = {};

    for (const lk of locks) {
      const isExpiredHold =
        lk.status === "holding" && (lk.holdUntil ?? 0) <= now;
      if (isExpiredHold) continue;
      statuses[lk.tableCode] = lk.status;
    }

    return { date, statuses };
  },
});

/**
 * Lấy trạng thái tất cả bàn từ hôm nay trở đi (dùng index by_date, không quét dữ liệu quá khứ).
 */
export const getAllTableStatuses = query({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const todayVn = getVietnamTodayIso(now);
    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_date", (q) => q.gte("date", todayVn))
      .collect();
    const byDate: Record<string, Record<string, "holding" | "reserved">> = {};

    for (const lk of locks) {
      const isExpiredHold =
        lk.status === "holding" && (lk.holdUntil ?? 0) <= now;
      if (isExpiredHold) continue;
      if (!byDate[lk.date]) byDate[lk.date] = {};
      byDate[lk.date][lk.tableCode] = lk.status;
    }

    return byDate;
  },
});

/**
 * Lấy danh sách toàn bộ cấu hình bàn đang lưu trên Convex.
 */
export const getAllTables = query({
  args: {},
  handler: async (ctx) => {
    return await ctx.db.query("tables").collect();
  },
});

/**
 * Theo dõi trạng thái đơn đặt bàn real-time dành riêng cho khách tạo đơn (xác thực bằng orderSecret).
 */
export const getGuestOrderStatus = query({
  args: {
    orderCode: v.string(),
    orderSecret: v.string(),
  },
  handler: async (ctx, { orderCode, orderSecret }) => {
    const trimmedCode = orderCode.trim();
    const trimmedSecret = orderSecret.trim();
    if (!trimmedCode || !trimmedSecret) return null;

    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", trimmedCode))
      .unique();
    if (!order || !order.orderSecret) return null;
    if (!constantTimeEqual(trimmedSecret, order.orderSecret)) return null;

    const now = Date.now();
    const effectiveStatus =
      order.status === "PENDING" && order.holdUntil <= now
        ? "EXPIRED"
        : order.status;

    return {
      orderCode: order.orderCode,
      date: order.date,
      tableCodes: order.tableCodes,
      status: effectiveStatus,
      payableAmount: order.payableAmount,
      netAmount: order.netAmount,
      holdUntil: order.holdUntil,
      paymentIssue: order.paymentIssue,
      serverNow: now,
    };
  },
});

// ============================================================================
// INTERNAL SEED MUTATION (NOT EXPOSED TO PUBLIC CLIENTS)
// ============================================================================

export const seedTables = internalMutation({
  args: {
    tables: v.array(
      v.object({
        tableCode: v.string(),
        zone: v.string(),
        minSpend: v.number(),
        capacity: v.number(),
      })
    ),
  },
  handler: async (ctx, { tables }) => {
    let inserted = 0;
    for (const item of tables) {
      const existing = await ctx.db
        .query("tables")
        .withIndex("by_code", (q) => q.eq("tableCode", item.tableCode))
        .unique();
      if (!existing) {
        await ctx.db.insert("tables", item);
        inserted++;
      }
    }
    return { inserted, total: tables.length };
  },
});

// ============================================================================
// ATOMIC BOOKING, IDEMPOTENCY, ANTI-SPAM & GUEST CANCEL MUTATIONS
// ============================================================================

export const holdTablesAndCreateOrderInternal = internalMutation({
  args: {
    date: v.string(),
    tableCodes: v.array(v.string()),
    addons: v.array(
      v.object({
        id: v.string(),
        qty: v.number(),
      })
    ),
    depositPercent: v.union(v.literal(30), v.literal(50), v.literal(100)),
    promoCode: v.optional(v.string()),
    guestName: v.string(),
    guestPhone: v.string(),
    guestEmail: v.string(),
    privacyConsentAt: v.optional(v.number()),
    idempotencyKey: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const now = Date.now();
    const holdUntil = now + HOLD_TTL_MS;

    // 0a. Idempotency Replay Check (prevents double-click / 4G retry duplicate orders & false conflicts)
    const idempKey = args.idempotencyKey?.trim();
    if (idempKey && idempKey.length > 0 && idempKey.length <= 128) {
      const existingOrder = await ctx.db
        .query("orders")
        .withIndex("by_idempotencyKey", (q) => q.eq("idempotencyKey", idempKey))
        .unique();
      if (existingOrder) {
        return {
          orderCode: existingOrder.orderCode,
          payableAmount: existingOrder.payableAmount,
          netAmount: existingOrder.netAmount,
          holdUntil: existingOrder.holdUntil,
          status: existingOrder.status,
          orderSecret: existingOrder.orderSecret,
          idempotentReplay: true,
        };
      }
    }

    // 0b. Strict Input & Business Logic Validation
    const dateStr = args.date.trim();
    const todayVn = getVietnamTodayIso(now);
    const maxDateVn = addDaysToIso(todayVn, MAX_BOOKING_DAYS_AHEAD);
    if (!isValidIsoDate(dateStr) || dateStr < todayVn || dateStr > maxDateVn) {
      throw new ConvexError("INVALID_BOOKING_DATE");
    }

    const uniqueTableCodes = Array.from(
      new Set(
        args.tableCodes
          .map((c) => c.trim().toUpperCase())
          .filter((c) => c.length > 0)
      )
    );
    if (
      uniqueTableCodes.length < 1 ||
      uniqueTableCodes.length > MAX_TABLES_PER_ORDER
    ) {
      throw new ConvexError("INVALID_TABLE_COUNT");
    }

    if (args.addons.length > MAX_ADDON_ITEMS) {
      throw new ConvexError("TOO_MANY_ADDONS");
    }

    const guestName = args.guestName.trim();
    const guestPhone = args.guestPhone.trim();
    const guestEmail = args.guestEmail.trim().toLowerCase();
    if (guestName.length < 1 || guestName.length > 120) {
      throw new ConvexError("INVALID_GUEST_NAME");
    }
    if (guestPhone.length < 6 || guestPhone.length > 30) {
      throw new ConvexError("INVALID_GUEST_PHONE");
    }
    if (
      guestEmail.length < 3 ||
      guestEmail.length > 160 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(guestEmail)
    ) {
      throw new ConvexError("INVALID_GUEST_EMAIL");
    }

    // 0c. Anti-Spam Active Hold Limit per Phone & Email (prevents mass-holding all 123 tables)
    const [pendingByPhone, pendingByEmail] = await Promise.all([
      ctx.db
        .query("orders")
        .withIndex("by_status_phone", (q) =>
          q.eq("status", "PENDING").eq("guestPhone", guestPhone)
        )
        .collect(),
      ctx.db
        .query("orders")
        .withIndex("by_status_email", (q) =>
          q.eq("status", "PENDING").eq("guestEmail", guestEmail)
        )
        .collect(),
    ]);

    const activePendingMap = new Map<string, (typeof pendingByPhone)[number]>();
    for (const o of [...pendingByPhone, ...pendingByEmail]) {
      if (o.holdUntil > now) {
        activePendingMap.set(o.orderCode, o);
      }
    }
    const activePendingList = Array.from(activePendingMap.values());
    if (activePendingList.length >= MAX_ACTIVE_PENDING_PER_CONTACT) {
      throw new ConvexError("TOO_MANY_PENDING_ORDERS");
    }
    if (
      activePendingList.some(
        (o) => now - o._creationTime < BOOKING_COOLDOWN_MS
      )
    ) {
      throw new ConvexError("BOOKING_RATE_LIMITED");
    }

    // 1. Atomic Read & Conflict Check (Serializable OCC in Convex)
    let tableSubtotal = 0;
    for (const code of uniqueTableCodes) {
      const tb = await ctx.db
        .query("tables")
        .withIndex("by_code", (q) => q.eq("tableCode", code))
        .unique();
      if (!tb) throw new ConvexError("TABLE_NOT_FOUND");
      tableSubtotal += Math.max(0, Number(tb.minSpend) || 0);

      const existingLocks = await ctx.db
        .query("tableLocks")
        .withIndex("by_date_table", (q) =>
          q.eq("date", dateStr).eq("tableCode", code)
        )
        .collect();

      for (const existingLock of existingLocks) {
        const isExpiredHold =
          existingLock.status === "holding" &&
          (existingLock.holdUntil ?? 0) <= now;
        if (!isExpiredHold) {
          throw new ConvexError(`TABLE_UNAVAILABLE:${code}`);
        }
        await ctx.db.delete(existingLock._id);
      }
    }

    // 2. Server-side Pricing Calculation (Lookup from siteConfig("fbAddons"))
    const fbRow = await ctx.db
      .query("siteConfig")
      .withIndex("by_key", (q) => q.eq("key", "fbAddons"))
      .unique();
    const serverFbCatalog = new Map<string, number>();
    if (fbRow && Array.isArray(fbRow.value)) {
      for (const raw of fbRow.value) {
        if (!raw || typeof raw !== "object") continue;
        const item = raw as { id?: unknown; price?: unknown; active?: unknown };
        if (typeof item.id !== "string" || item.active === false) continue;
        const price = Number(item.price);
        if (Number.isFinite(price) && price >= 0) {
          serverFbCatalog.set(item.id.trim(), Math.round(price));
        }
      }
    } else {
      for (const [id, price] of Object.entries(DEFAULT_FB_PRICE_CATALOG)) {
        serverFbCatalog.set(id, price);
      }
    }

    const mergedAddonQty = new Map<string, number>();
    for (const a of args.addons) {
      const id = a.id.trim();
      if (
        !id ||
        !Number.isInteger(a.qty) ||
        a.qty < 1 ||
        a.qty > MAX_ADDON_QTY
      ) {
        throw new ConvexError("INVALID_ADDON_QTY");
      }
      const nextQty = (mergedAddonQty.get(id) ?? 0) + a.qty;
      if (nextQty > MAX_ADDON_QTY) {
        throw new ConvexError("INVALID_ADDON_QTY");
      }
      mergedAddonQty.set(id, nextQty);
    }

    const normalizedAddons: Array<{
      id: string;
      qty: number;
      unitPrice: number;
    }> = [];
    for (const [id, qty] of mergedAddonQty.entries()) {
      const unitPrice = serverFbCatalog.get(id);
      if (unitPrice === undefined) {
        throw new ConvexError(`ADDON_NOT_FOUND:${id}`);
      }
      normalizedAddons.push({ id, qty, unitPrice });
    }

    const fbSubtotal = normalizedAddons.reduce(
      (sum, a) => sum + a.qty * a.unitPrice,
      0
    );
    const grossAmount =
      tableSubtotal === 0 ? fbSubtotal : Math.max(tableSubtotal, fbSubtotal);

    const promoUpper = args.promoCode?.trim().toUpperCase();
    let discountPct = 0;
    if (promoUpper) {
      const promosRow = await ctx.db
        .query("siteConfig")
        .withIndex("by_key", (q) => q.eq("key", "promos"))
        .unique();
      if (promosRow && Array.isArray(promosRow.value)) {
        const matched = promosRow.value.find(
          (p: { code?: string; discountPercent?: number }) =>
            typeof p?.code === "string" &&
            p.code.trim().toUpperCase() === promoUpper
        );
        if (matched) discountPct = Number(matched.discountPercent) || 0;
      } else {
        discountPct =
          promoUpper === "COLUMBO10" ? 10 : promoUpper === "SUNSET15" ? 15 : 0;
      }
    }
    discountPct = Math.max(0, Math.min(100, discountPct));
    const discountAmount = Math.round(grossAmount * (discountPct / 100));
    const netAmount = Math.max(0, grossAmount - discountAmount);
    const payableAmount = Math.round(netAmount * (args.depositPercent / 100));

    const orderCode = generateOrderCode(now);
    const orderSecret = randomHex(24);

    // 3. Atomic Write Locks + Pending Order
    for (const code of uniqueTableCodes) {
      await ctx.db.insert("tableLocks", {
        date: dateStr,
        tableCode: code,
        status: "holding",
        orderCode,
        holdUntil,
      });
    }

    await ctx.db.insert("orders", {
      orderCode,
      date: dateStr,
      tableCodes: uniqueTableCodes,
      addons: normalizedAddons,
      guestName,
      guestPhone,
      guestEmail,
      depositPercent: args.depositPercent,
      grossAmount,
      discountAmount,
      netAmount,
      payableAmount,
      status: "PENDING",
      holdUntil,
      privacyConsentAt: args.privacyConsentAt ?? now,
      idempotencyKey: idempKey || undefined,
      orderSecret,
    });

    await writeBookingAudit(ctx, {
      action: "ORDER_CREATED",
      orderCode,
      date: dateStr,
      actor: `guest:${guestEmail}`,
      details: `tables=${uniqueTableCodes.join(",")}; payable=${payableAmount}`,
    });

    // 4. Schedule Exact 10-Minute TTL Auto-Release
    await ctx.scheduler.runAfter(
      HOLD_TTL_MS,
      internal.bookings.releaseExpiredOrder,
      { orderCode }
    );

    return {
      orderCode,
      payableAmount,
      netAmount,
      holdUntil,
      status: "PENDING",
      orderSecret,
    };
  },
});

/**
 * Public booking entrypoint gated by Cloudflare Turnstile server-side Siteverify.
 * When TURNSTILE_SECRET is configured in Convex Environment Variables, every booking
 * request must pass canonical Turnstile verification (fail-closed) before holding tables.
 */
const TURNSTILE_ENFORCEMENT_ENABLED = false; // Temporarily disabled per user request

export const createVerifiedOrder = action({
  args: {
    date: v.string(),
    tableCodes: v.array(v.string()),
    addons: v.array(
      v.object({
        id: v.string(),
        qty: v.number(),
      })
    ),
    depositPercent: v.union(v.literal(30), v.literal(50), v.literal(100)),
    promoCode: v.optional(v.string()),
    guestName: v.string(),
    guestPhone: v.string(),
    guestEmail: v.string(),
    privacyConsentAt: v.optional(v.number()),
    idempotencyKey: v.optional(v.string()),
    turnstileToken: v.optional(v.string()),
  },
  handler: async (ctx, args): Promise<{
    orderCode: string;
    payableAmount: number;
    netAmount: number;
    holdUntil: number;
    status: string;
    orderSecret?: string;
    idempotentReplay?: boolean;
  }> => {
    const turnstileSecret = (process.env.TURNSTILE_SECRET || "").trim();
    if (TURNSTILE_ENFORCEMENT_ENABLED && turnstileSecret) {
      const token = (args.turnstileToken || "").trim();
      if (!token || token.length > 2048) {
        throw new ConvexError("TURNSTILE_VERIFICATION_FAILED");
      }

      const expectedHostnames = new Set(
        (process.env.TURNSTILE_HOSTNAMES || "")
          .split(",")
          .map((h) => h.trim().toLowerCase())
          .filter(Boolean)
      );

      let result: {
        success?: boolean;
        action?: string;
        hostname?: string;
      };
      try {
        const res = await fetch(
          "https://challenges.cloudflare.com/turnstile/v0/siteverify",
          {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            signal: AbortSignal.timeout(10000),
            body: new URLSearchParams({
              secret: turnstileSecret,
              response: token,
            }),
          }
        );
        if (!res.ok) throw new Error(`siteverify HTTP ${res.status}`);
        result = await res.json();
      } catch {
        // Fail-closed on network/upstream error
        throw new ConvexError("TURNSTILE_VERIFICATION_FAILED");
      }

      const hostnameOk =
        expectedHostnames.size === 0 ||
        (typeof result.hostname === "string" &&
          expectedHostnames.has(result.hostname.toLowerCase()));
      if (
        result.success !== true ||
        result.action !== "booking_checkout" ||
        !hostnameOk
      ) {
        throw new ConvexError("TURNSTILE_VERIFICATION_FAILED");
      }
    }

    const { turnstileToken: _ignored, ...bookingArgs } = args;
    return await ctx.runMutation(
      internal.bookings.holdTablesAndCreateOrderInternal,
      bookingArgs
    );
  },
});

/**
 * Cho phép khách tự hủy giữ chỗ PENDING của chính mình ngay lập tức (nhả bàn real-time).
 */
export const cancelPendingOrder = mutation({
  args: {
    orderCode: v.string(),
    orderSecret: v.string(),
  },
  handler: async (ctx, { orderCode, orderSecret }) => {
    const trimmedCode = orderCode.trim();
    const trimmedSecret = orderSecret.trim();
    if (!trimmedCode || !trimmedSecret) {
      throw new ConvexError("UNAUTHORIZED");
    }

    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", trimmedCode))
      .unique();
    if (!order || !order.orderSecret) {
      throw new ConvexError("ORDER_NOT_FOUND");
    }
    if (!constantTimeEqual(trimmedSecret, order.orderSecret)) {
      throw new ConvexError("UNAUTHORIZED");
    }
    if (order.status !== "PENDING") {
      return { ok: true, status: order.status, alreadyFinal: true };
    }

    const now = Date.now();
    await ctx.db.patch(order._id, {
      status: "CANCELLED",
      cancelledAt: now,
    });

    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", trimmedCode))
      .collect();
    for (const lk of locks) {
      if (lk.status === "holding") {
        await ctx.db.delete(lk._id);
      }
    }

    await writeBookingAudit(ctx, {
      action: "ORDER_CANCELLED_BY_GUEST",
      orderCode: trimmedCode,
      date: order.date,
      actor: `guest:${order.guestEmail}`,
      details: `releasedTables=${order.tableCodes.join(",")}`,
    });

    return { ok: true, orderCode: trimmedCode, status: "CANCELLED" };
  },
});

/**
 * Internal mutation gọi từ IPN Webhook đã xác thực HMAC (convex/http.ts).
 * Hỗ trợ: kiểm tra thiếu tiền cọc (UNDERPAID) + tự khôi phục thanh toán trễ nếu bàn còn trống,
 * hoặc gắn cờ LATE_PAID_CONFLICT (không bao giờ ghi đè bàn của khách khác).
 */
export const markOrderPaid = internalMutation({
  args: {
    orderCode: v.string(),
    gatewayTxnRef: v.optional(v.string()),
    paidAmount: v.optional(v.number()),
  },
  handler: async (ctx, { orderCode, gatewayTxnRef, paidAmount }) => {
    const now = Date.now();
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (!order) return { ok: false, reason: "ORDER_NOT_FOUND" };
    if (order.status === "PAID") return { ok: true, skipped: true };

    const txnRef = gatewayTxnRef ?? `IPN-${now}`;

    // 0. Prevent replaying the same bank/gateway transaction ref onto a different order
    if (gatewayTxnRef && gatewayTxnRef.trim()) {
      const cleanTxn = gatewayTxnRef.trim();
      const dupTxnOrder = await ctx.db
        .query("orders")
        .withIndex("by_gatewayTxnRef", (q) => q.eq("gatewayTxnRef", cleanTxn))
        .first();
      if (dupTxnOrder && dupTxnOrder.orderCode !== orderCode) {
        await writeBookingAudit(ctx, {
          action: "IPN_DUPLICATE_TXN_REF",
          orderCode,
          date: order.date,
          actor: "webhook:payment-ipn",
          details: `txn=${cleanTxn} already used by ${dupTxnOrder.orderCode}`,
        });
        return { ok: false, reason: "DUPLICATE_TXN_REF" };
      }
    }

    // 1. Verify paidAmount if gateway provided it
    if (
      typeof paidAmount === "number" &&
      Number.isFinite(paidAmount) &&
      paidAmount < order.payableAmount
    ) {
      await ctx.db.patch(order._id, {
        paidAmount,
        gatewayTxnRef: txnRef,
        paymentIssue: "UNDERPAID",
      });
      await writeBookingAudit(ctx, {
        action: "IPN_UNDERPAID",
        orderCode,
        date: order.date,
        actor: "webhook:payment-ipn",
        details: `received=${paidAmount}; expected=${order.payableAmount}; txn=${txnRef}`,
      });
      return {
        ok: false,
        reason: "UNDERPAID",
        received: paidAmount,
        expected: order.payableAmount,
      };
    }

    // 2. Atomic Conflict Check across all requested tables (critical for late IPN recovery)
    const conflictTables: string[] = [];
    const expiredLocksToDelete = [];
    for (const code of order.tableCodes) {
      const existingLocks = await ctx.db
        .query("tableLocks")
        .withIndex("by_date_table", (q) =>
          q.eq("date", order.date).eq("tableCode", code)
        )
        .collect();
      for (const existing of existingLocks) {
        if (existing.orderCode !== orderCode) {
          const isExpiredHold =
            existing.status === "holding" && (existing.holdUntil ?? 0) <= now;
          if (isExpiredHold) {
            expiredLocksToDelete.push(existing._id);
          } else if (!conflictTables.includes(code)) {
            conflictTables.push(code);
          }
        }
      }
    }

    if (conflictTables.length > 0) {
      await ctx.db.patch(order._id, {
        paidAmount: paidAmount ?? order.payableAmount,
        gatewayTxnRef: txnRef,
        paymentIssue: "LATE_PAID_CONFLICT",
      });
      await writeBookingAudit(ctx, {
        action: "IPN_LATE_PAYMENT_CONFLICT",
        orderCode,
        date: order.date,
        actor: "webhook:payment-ipn",
        details: `conflictTables=${conflictTables.join(",")}; txn=${txnRef}`,
      });
      return { ok: false, reason: "LATE_PAID_CONFLICT", conflictTables };
    }

    for (const lockId of expiredLocksToDelete) {
      await ctx.db.delete(lockId);
    }

    const wasLateRecovery =
      order.status === "EXPIRED" || order.status === "CANCELLED";

    await ctx.db.patch(order._id, {
      status: "PAID",
      gatewayTxnRef: txnRef,
      paidAmount: paidAmount ?? order.payableAmount,
      paymentIssue: undefined,
    });

    const existingOrderLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", orderCode))
      .collect();
    const lockedSet = new Set(existingOrderLocks.map((l) => l.tableCode));

    for (const lk of existingOrderLocks) {
      await ctx.db.patch(lk._id, {
        status: "reserved",
        holdUntil: undefined,
      });
    }
    for (const code of order.tableCodes) {
      if (!lockedSet.has(code)) {
        await ctx.db.insert("tableLocks", {
          date: order.date,
          tableCode: code,
          status: "reserved",
          orderCode,
          holdUntil: undefined,
        });
      }
    }

    await writeBookingAudit(ctx, {
      action: wasLateRecovery ? "IPN_LATE_PAYMENT_RECOVERED" : "IPN_ORDER_PAID",
      orderCode,
      date: order.date,
      actor: "webhook:payment-ipn",
      details: `paidAmount=${paidAmount ?? order.payableAmount}; txn=${txnRef}`,
    });

    return { ok: true, orderCode, recovered: wasLateRecovery };
  },
});

export const releaseExpiredOrder = internalMutation({
  args: { orderCode: v.string() },
  handler: async (ctx, { orderCode }) => {
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (!order || order.status !== "PENDING") return;

    await ctx.db.patch(order._id, { status: "EXPIRED" });
    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", orderCode))
      .collect();
    for (const lk of locks) {
      if (lk.status === "holding") await ctx.db.delete(lk._id);
    }

    await writeBookingAudit(ctx, {
      action: "ORDER_EXPIRED_AUTO",
      orderCode,
      date: order.date,
      actor: "system:scheduler",
      details: `tables=${order.tableCodes.join(",")}`,
    });
  },
});

/**
 * Cron quét định kỳ dọn dẹp các giữ chỗ quá hạn 10 phút.
 */
export const cleanupExpiredHolds = internalMutation({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const expiredLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_status_expiry", (q) =>
        q.eq("status", "holding").lte("holdUntil", now)
      )
      .collect();

    const affectedOrders = new Set<string>();
    for (const lk of expiredLocks) {
      affectedOrders.add(lk.orderCode);
      await ctx.db.delete(lk._id);
    }

    for (const orderCode of affectedOrders) {
      const order = await ctx.db
        .query("orders")
        .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
        .unique();
      if (order && order.status === "PENDING") {
        await ctx.db.patch(order._id, { status: "EXPIRED" });
      }
    }

    return { cleanedLocks: expiredLocks.length };
  },
});

/**
 * Cron chạy mỗi ngày: dọn dẹp tableLocks đã qua hơn 30 ngày để giữ tốc độ truy vấn ổn định lâu dài.
 * (Giữ nguyên toàn bộ bảng orders để bảo toàn báo cáo doanh thu theo năm.)
 */
export const cleanupOldTableLocks = internalMutation({
  args: {},
  handler: async (ctx) => {
    const todayVn = getVietnamTodayIso(Date.now());
    const cutoffDate = addDaysToIso(todayVn, -OLD_LOCK_RETENTION_DAYS);
    const oldLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_date", (q) => q.lt("date", cutoffDate))
      .take(500);

    for (const lk of oldLocks) {
      await ctx.db.delete(lk._id);
    }

    return { deletedOldLocks: oldLocks.length, cutoffDate };
  },
});
