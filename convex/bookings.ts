import { query, mutation, internalMutation } from "./_generated/server";
import { internal } from "./_generated/api";
import { v, ConvexError } from "convex/values";

const HOLD_TTL_MS = 10 * 60 * 1000; // 10 minutes Atomic Soft-Lock

// ============================================================================
// REAL-TIME QUERIES
// ============================================================================

/**
 * Lấy trạng thái tất cả bàn theo một ngày cụ thể (real-time subscription).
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
    const activeLocks: Array<{
      tableCode: string;
      status: "holding" | "reserved";
      orderCode: string;
      holdUntil?: number;
    }> = [];

    for (const lk of locks) {
      const isExpiredHold =
        lk.status === "holding" && (lk.holdUntil ?? 0) <= now;
      if (isExpiredHold) continue;
      statuses[lk.tableCode] = lk.status;
      activeLocks.push({
        tableCode: lk.tableCode,
        status: lk.status,
        orderCode: lk.orderCode,
        holdUntil: lk.holdUntil,
      });
    }

    return { date, statuses, locks: activeLocks };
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
// SEED & ADMIN MUTATIONS
// ============================================================================

/**
 * Đồng bộ / khởi tạo danh sách bàn mặc định (idempotent).
 */
export const seedTables = mutation({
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

/**
 * Cập nhật trạng thái một bàn theo ngày (dùng cho Admin / Map Builder).
 */
export const setTableStatus = mutation({
  args: {
    date: v.string(),
    tableCode: v.string(),
    status: v.union(
      v.literal("available"),
      v.literal("holding"),
      v.literal("reserved")
    ),
  },
  handler: async (ctx, { date, tableCode, status }) => {
    const existing = await ctx.db
      .query("tableLocks")
      .withIndex("by_date_table", (q) =>
        q.eq("date", date).eq("tableCode", tableCode)
      )
      .unique();

    if (status === "available") {
      if (existing) await ctx.db.delete(existing._id);
      return { date, tableCode, status: "available" };
    }

    const now = Date.now();
    const holdUntil = status === "holding" ? now + HOLD_TTL_MS : undefined;

    if (existing) {
      await ctx.db.patch(existing._id, {
        status,
        holdUntil,
      });
    } else {
      await ctx.db.insert("tableLocks", {
        date,
        tableCode,
        status,
        orderCode: `ADMIN-${now}`,
        holdUntil,
      });
    }
    return { date, tableCode, status };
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
        unitPrice: v.optional(v.number()),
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

    // 1. Atomic Read & Conflict Check (Serializable OCC in Convex)
    let tableSubtotal = 0;
    for (const code of args.tableCodes) {
      const tb = await ctx.db
        .query("tables")
        .withIndex("by_code", (q) => q.eq("tableCode", code))
        .unique();
      if (!tb) throw new ConvexError("TABLE_NOT_FOUND");
      tableSubtotal += tb.minSpend;

      const existingLock = await ctx.db
        .query("tableLocks")
        .withIndex("by_date_table", (q) =>
          q.eq("date", args.date).eq("tableCode", code)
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

    // 2. Server-side Pricing Calculation
    const normalizedAddons = args.addons.map((a) => ({
      id: a.id,
      qty: a.qty,
      unitPrice: a.unitPrice ?? 0,
    }));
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
            typeof p?.code === "string" && p.code.trim().toUpperCase() === promoUpper
        );
        if (matched) discountPct = Number(matched.discountPercent) || 0;
      } else {
        discountPct =
          promoUpper === "COLUMBO10" ? 10 : promoUpper === "SUNSET15" ? 15 : 0;
      }
    }
    const discountAmount = Math.round(grossAmount * (discountPct / 100));
    const netAmount = Math.max(0, grossAmount - discountAmount);
    const payableAmount = Math.round(netAmount * (args.depositPercent / 100));

    const orderCode = `CLB-${now}-${Math.floor(1000 + Math.random() * 9000)}`;

    // 3. Atomic Write Locks + Pending Order
    for (const code of args.tableCodes) {
      await ctx.db.insert("tableLocks", {
        date: args.date,
        tableCode: code,
        status: "holding",
        orderCode,
        holdUntil,
      });
    }

    await ctx.db.insert("orders", {
      orderCode,
      date: args.date,
      tableCodes: args.tableCodes,
      addons: normalizedAddons,
      guestName: args.guestName.trim(),
      guestPhone: args.guestPhone.trim(),
      guestEmail: args.guestEmail.trim(),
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

    return { orderCode, payableAmount, netAmount, holdUntil };
  },
});

/**
 * Xác nhận thanh toán từ client sandbox (chuyển trạng thái bàn holding -> reserved).
 */
export const confirmOrderPayment = mutation({
  args: {
    orderCode: v.string(),
    gatewayTxnRef: v.optional(v.string()),
  },
  handler: async (ctx, { orderCode, gatewayTxnRef }) => {
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (!order) throw new ConvexError("ORDER_NOT_FOUND");
    if (order.status === "EXPIRED") throw new ConvexError("ORDER_EXPIRED");

    await ctx.db.patch(order._id, {
      status: "PAID",
      gatewayTxnRef: gatewayTxnRef ?? `TXN-${Date.now()}`,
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

    return { orderCode, status: "PAID" };
  },
});

/**
 * Internal mutation gọi từ IPN Webhook (convex/http.ts).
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
