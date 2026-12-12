import { query, mutation, internalMutation } from "./_generated/server";
import { internal } from "./_generated/api";
import { v, ConvexError } from "convex/values";

const HOLD_TTL_MS = 10 * 60 * 1000; // 10 minutes Atomic Soft-Lock
const MAX_TABLES_PER_ORDER = 5;
const MAX_ADDON_ITEMS = 30;
const MAX_ADDON_QTY = 50;
const MAX_BOOKING_DAYS_AHEAD = 365;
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

function generateOrderCode(nowMs: number): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  const suffix = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return `CLB-${nowMs}-${suffix}`;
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
 * Lấy trạng thái tất cả bàn trên mọi ngày (đồng bộ sơ đồ, thanh 5 ngày và lịch tháng real-time).
 */
export const getAllTableStatuses = query({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const locks = await ctx.db.query("tableLocks").collect();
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

// ============================================================================
// INTERNAL SEED MUTATION (NOT EXPOSED TO PUBLIC CLIENTS)
// ============================================================================

/**
 * Đồng bộ / khởi tạo danh sách bàn mặc định (chỉ gọi nội bộ từ server/admin).
 */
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
// ATOMIC BOOKING & LOCKING MUTATIONS
// ============================================================================

export const holdTablesAndCreateOrder = mutation({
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
  },
  handler: async (ctx, args) => {
    const now = Date.now();
    const holdUntil = now + HOLD_TTL_MS;

    // 0. Strict Input & Business Logic Validation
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

    // 1. Atomic Read & Conflict Check (Serializable OCC in Convex)
    let tableSubtotal = 0;
    for (const code of uniqueTableCodes) {
      const tb = await ctx.db
        .query("tables")
        .withIndex("by_code", (q) => q.eq("tableCode", code))
        .unique();
      if (!tb) throw new ConvexError("TABLE_NOT_FOUND");
      tableSubtotal += Math.max(0, Number(tb.minSpend) || 0);

      const existingLock = await ctx.db
        .query("tableLocks")
        .withIndex("by_date_table", (q) =>
          q.eq("date", dateStr).eq("tableCode", code)
        )
        .unique();

      if (existingLock) {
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

    const normalizedAddons: Array<{ id: string; qty: number; unitPrice: number }> =
      [];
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
    });

    // 4. Schedule Exact 10-Minute TTL Auto-Release
    await ctx.scheduler.runAfter(
      HOLD_TTL_MS,
      internal.bookings.releaseExpiredOrder,
      { orderCode }
    );

    return { orderCode, payableAmount, netAmount, holdUntil, status: "PENDING" };
  },
});

/**
 * Internal mutation gọi từ IPN Webhook đã xác thực HMAC (convex/http.ts).
 */
export const markOrderPaid = internalMutation({
  args: {
    orderCode: v.string(),
    gatewayTxnRef: v.optional(v.string()),
  },
  handler: async (ctx, { orderCode, gatewayTxnRef }) => {
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (!order || order.status === "PAID") return { ok: true, skipped: true };
    if (order.status === "EXPIRED") {
      return { ok: false, reason: "ORDER_EXPIRED" };
    }

    await ctx.db.patch(order._id, {
      status: "PAID",
      gatewayTxnRef: gatewayTxnRef ?? `IPN-${Date.now()}`,
    });

    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", orderCode))
      .collect();
    for (const lk of locks) {
      await ctx.db.patch(lk._id, {
        status: "reserved",
        holdUntil: undefined,
      });
    }

    return { ok: true, orderCode };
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
