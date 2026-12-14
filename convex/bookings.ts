import {
  query,
  mutation,
  action,
  internalQuery,
  internalMutation,
  internalAction,
  MutationCtx,
  QueryCtx,
} from "./_generated/server";
import { internal } from "./_generated/api";
import { v, ConvexError } from "convex/values";

const HOLD_TTL_MS = 10 * 60 * 1000; // 10 minutes Atomic Soft-Lock
const DEFAULT_MIN_DEPOSIT_PER_TABLE = 500000; // 500,000 VND / bàn mặc định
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

type TimeFrameId = "A" | "B" | "C";
const ALL_TIME_FRAMES: TimeFrameId[] = ["A", "B", "C"];
const TIME_FRAME_VALIDATOR = v.union(
  v.literal("A"),
  v.literal("B"),
  v.literal("C")
);

function doesLockOverlapFrame(
  lockFrame: TimeFrameId | undefined,
  targetFrame: TimeFrameId | undefined
): boolean {
  if (!lockFrame || !targetFrame) return true; // Legacy whole-day locks safely block all frames
  return lockFrame === targetFrame;
}

function isFrameEndedVietnam(
  dateStr: string,
  frame: TimeFrameId,
  nowMs: number
): boolean {
  const vnDate = new Date(nowMs + VIETNAM_OFFSET_MS);
  const todayVn = vnDate.toISOString().slice(0, 10);
  if (dateStr > todayVn) return false;
  if (dateStr < todayVn) return true;
  const mins = vnDate.getUTCHours() * 60 + vnDate.getUTCMinutes();
  if (frame === "A") return mins >= 14 * 60 + 30; // 10:00–15:00 cutoff 14:30
  if (frame === "B") return mins >= 20 * 60 + 30; // 15:00–21:00 cutoff 20:30
  return false; // Frame C (21:00–03:00) open throughout the evening
}

function applyLockToFrameMap(
  byFrame: Record<TimeFrameId, Record<string, "holding" | "reserved">>,
  tableCode: string,
  status: "holding" | "reserved",
  lockFrame: TimeFrameId | undefined
) {
  const targetFrames: TimeFrameId[] = lockFrame ? [lockFrame] : ALL_TIME_FRAMES;
  for (const f of targetFrames) {
    const prev = byFrame[f][tableCode];
    if (prev !== "reserved") {
      byFrame[f][tableCode] = status;
    }
  }
}

function isExpiredTableLock(
  lk: { status: "holding" | "reserved"; holdUntil?: number },
  now: number
): boolean {
  return (
    lk.status === "holding" &&
    typeof lk.holdUntil === "number" &&
    lk.holdUntil > 0 &&
    lk.holdUntil <= now
  );
}

// ============================================================================
// REAL-TIME QUERIES
// ============================================================================

/**
 * Lấy trạng thái tất cả bàn theo một ngày cụ thể (tách riêng 3 khung giờ A/B/C real-time).
 * Chỉ trả về trạng thái công khai, không lộ orderCode của đơn khác.
 */
export const getTableStatusesByDate = query({
  args: {
    date: v.string(),
    timeFrame: v.optional(TIME_FRAME_VALIDATOR),
  },
  handler: async (ctx, { date, timeFrame }) => {
    const now = Date.now();
    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_date_table", (q) => q.eq("date", date))
      .collect();

    const byFrame: Record<TimeFrameId, Record<string, "holding" | "reserved">> = {
      A: {},
      B: {},
      C: {},
    };

    for (const lk of locks) {
      if (isExpiredTableLock(lk, now)) continue;
      applyLockToFrameMap(byFrame, lk.tableCode, lk.status, lk.timeFrame);
    }

    const activeFrame: TimeFrameId = timeFrame || "B";
    return {
      date,
      timeFrame: activeFrame,
      statuses: byFrame[activeFrame],
      byFrame,
    };
  },
});

/**
 * Lấy trạng thái tất cả bàn từ hôm nay trở đi theo từng ngày & từng khung giờ A/B/C.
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
    const byDate: Record<
      string,
      Record<TimeFrameId, Record<string, "holding" | "reserved">>
    > = {};

    for (const lk of locks) {
      if (isExpiredTableLock(lk, now)) continue;
      if (!byDate[lk.date]) {
        byDate[lk.date] = { A: {}, B: {}, C: {} };
      }
      applyLockToFrameMap(byDate[lk.date], lk.tableCode, lk.status, lk.timeFrame);
    }

    return byDate;
  },
});

/**
 * Kiểm tra trạng thái phiên tạm giữ bàn 10 phút khi khách đang trong luồng thanh toán (Finns style).
 */
export const getCheckoutHoldStatus = query({
  args: { holdToken: v.string() },
  handler: async (ctx, { holdToken }) => {
    const trimmed = holdToken.trim();
    if (!trimmed) return { active: false };
    const now = Date.now();
    const hold = await ctx.db
      .query("checkoutHolds")
      .withIndex("by_holdToken", (q) => q.eq("holdToken", trimmed))
      .unique();
    if (!hold || hold.holdUntil <= now || hold.tableCodes.length === 0) {
      return { active: false, serverNow: now };
    }
    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", hold.holdKey))
      .collect();
    const aliveCodes = locks
      .filter((lk) => lk.status === "holding" && !isExpiredTableLock(lk, now))
      .map((lk) => lk.tableCode);
    if (aliveCodes.length === 0) {
      return { active: false, serverNow: now };
    }
    return {
      active: true,
      holdKey: hold.holdKey,
      date: hold.date,
      timeFrame: hold.timeFrame || "B",
      arrivalTime: hold.arrivalTime,
      tableCodes: aliveCodes,
      holdUntil: hold.holdUntil,
      serverNow: now,
    };
  },
});

/**
 * Khóa tạm bàn 10 phút theo đúng ngày + khung giờ A/B/C ngay khi khách bấm "Đặt bàn này ngay".
 */
export const acquireTableHold = mutation({
  args: {
    date: v.string(),
    tableCode: v.string(),
    timeFrame: v.optional(TIME_FRAME_VALIDATOR),
    arrivalTime: v.optional(v.string()),
    holdToken: v.optional(v.string()),
  },
  handler: async (ctx, { date, tableCode, timeFrame, arrivalTime, holdToken }) => {
    const now = Date.now();
    const dateStr = date.trim();
    const code = tableCode.trim().toUpperCase();
    const frame: TimeFrameId = timeFrame || "B";
    const cleanArrival = arrivalTime?.trim().slice(0, 16) || undefined;
    const todayVn = getVietnamTodayIso(now);
    const maxDateVn = addDaysToIso(todayVn, MAX_BOOKING_DAYS_AHEAD);
    if (!isValidIsoDate(dateStr) || dateStr < todayVn || dateStr > maxDateVn) {
      throw new ConvexError("INVALID_BOOKING_DATE");
    }
    if (isFrameEndedVietnam(dateStr, frame, now)) {
      throw new ConvexError("TIME_FRAME_ENDED");
    }

    const tb = await ctx.db
      .query("tables")
      .withIndex("by_code", (q) => q.eq("tableCode", code))
      .unique();
    if (!tb) throw new ConvexError("TABLE_NOT_FOUND");

    // Kiểm tra phiên giữ bàn hiện có của chính khách (nếu khác ngày hoặc khác khung giờ thì nhả sạch lock cũ)
    let existingHold = null;
    const cleanToken = (holdToken || "").trim();
    if (cleanToken) {
      const found = await ctx.db
        .query("checkoutHolds")
        .withIndex("by_holdToken", (q) => q.eq("holdToken", cleanToken))
        .unique();
      if (found) {
        if (
          found.holdUntil <= now ||
          found.date !== dateStr ||
          (found.timeFrame || "B") !== frame
        ) {
          const oldLocks = await ctx.db
            .query("tableLocks")
            .withIndex("by_order", (q) => q.eq("orderCode", found.holdKey))
            .collect();
          for (const lk of oldLocks) await ctx.db.delete(lk._id);
          await ctx.db.delete(found._id);
        } else {
          existingHold = found;
        }
      }
    }

    const activeHoldKey = existingHold?.holdKey || `HOLD-${now}-${randomHex(4).toUpperCase()}`;
    const activeHoldToken = existingHold?.holdToken || randomHex(24);

    if (existingHold && existingHold.tableCodes.includes(code)) {
      const myLocks = await ctx.db
        .query("tableLocks")
        .withIndex("by_order", (q) => q.eq("orderCode", activeHoldKey))
        .collect();
      const hasMyLock = myLocks.some(
        (lk) =>
          lk.tableCode === code &&
          lk.status === "holding" &&
          doesLockOverlapFrame(lk.timeFrame, frame) &&
          !isExpiredTableLock(lk, now)
      );
      if (hasMyLock) {
        if (cleanArrival && cleanArrival !== existingHold.arrivalTime) {
          await ctx.db.patch(existingHold._id, { arrivalTime: cleanArrival });
        }
        return {
          holdToken: activeHoldToken,
          holdKey: activeHoldKey,
          date: dateStr,
          timeFrame: frame,
          arrivalTime: cleanArrival || existingHold.arrivalTime,
          tableCodes: existingHold.tableCodes,
          holdUntil: existingHold.holdUntil,
          serverNow: now,
        };
      }
    }

    const currentCodes = existingHold ? [...existingHold.tableCodes] : [];
    if (!currentCodes.includes(code) && currentCodes.length >= MAX_TABLES_PER_ORDER) {
      throw new ConvexError("INVALID_TABLE_COUNT");
    }

    // Kiểm tra xung đột nguyên tử CHỈ trong khung giờ đang chọn (trừ đơn cũ khóa cả ngày)
    const existingLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_date_table", (q) =>
        q.eq("date", dateStr).eq("tableCode", code)
      )
      .collect();
    for (const lk of existingLocks) {
      if (lk.orderCode === activeHoldKey) continue;
      if (!doesLockOverlapFrame(lk.timeFrame, frame)) continue;
      if (isExpiredTableLock(lk, now)) {
        await ctx.db.delete(lk._id);
      } else {
        throw new ConvexError(`TABLE_UNAVAILABLE:${code}`);
      }
    }

    const holdUntil = existingHold ? existingHold.holdUntil : now + HOLD_TTL_MS;
    const alreadyHasLock = existingLocks.some(
      (lk) => lk.orderCode === activeHoldKey && lk.timeFrame === frame
    );
    if (!alreadyHasLock) {
      await ctx.db.insert("tableLocks", {
        date: dateStr,
        tableCode: code,
        timeFrame: frame,
        status: "holding",
        orderCode: activeHoldKey,
        holdUntil,
      });
    }

    const nextCodes = currentCodes.includes(code)
      ? currentCodes
      : [...currentCodes, code];

    if (existingHold) {
      await ctx.db.patch(existingHold._id, {
        tableCodes: nextCodes,
        timeFrame: frame,
        arrivalTime: cleanArrival || existingHold.arrivalTime,
        holdUntil,
      });
    } else {
      await ctx.db.insert("checkoutHolds", {
        holdKey: activeHoldKey,
        holdToken: activeHoldToken,
        date: dateStr,
        timeFrame: frame,
        arrivalTime: cleanArrival,
        tableCodes: nextCodes,
        holdUntil,
        createdAt: now,
      });
      await ctx.scheduler.runAfter(
        HOLD_TTL_MS,
        internal.bookings.releaseExpiredCheckoutHold,
        { holdKey: activeHoldKey }
      );
    }

    return {
      holdToken: activeHoldToken,
      holdKey: activeHoldKey,
      date: dateStr,
      timeFrame: frame,
      arrivalTime: cleanArrival || existingHold?.arrivalTime,
      tableCodes: nextCodes,
      holdUntil,
      serverNow: now,
    };
  },
});

/**
 * Nhả tạm giữ 1 bàn cụ thể hoặc toàn bộ bàn trong phiên checkout hiện tại của khách.
 */
export const releaseTableHold = mutation({
  args: {
    holdToken: v.string(),
    tableCode: v.optional(v.string()),
  },
  handler: async (ctx, { holdToken, tableCode }) => {
    const trimmed = holdToken.trim();
    if (!trimmed) return { ok: true, tableCodes: [] as string[] };
    const hold = await ctx.db
      .query("checkoutHolds")
      .withIndex("by_holdToken", (q) => q.eq("holdToken", trimmed))
      .unique();
    if (!hold) return { ok: true, tableCodes: [] as string[] };

    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", hold.holdKey))
      .collect();

    const targetCode = tableCode?.trim().toUpperCase();
    if (targetCode) {
      for (const lk of locks) {
        if (lk.tableCode === targetCode && lk.status === "holding") {
          await ctx.db.delete(lk._id);
        }
      }
      const remaining = hold.tableCodes.filter((c) => c !== targetCode);
      if (remaining.length === 0) {
        await ctx.db.delete(hold._id);
        return { ok: true, tableCodes: [] as string[], cleared: true };
      }
      await ctx.db.patch(hold._id, { tableCodes: remaining });
      return { ok: true, tableCodes: remaining, holdUntil: hold.holdUntil };
    }

    for (const lk of locks) {
      if (lk.status === "holding") await ctx.db.delete(lk._id);
    }
    await ctx.db.delete(hold._id);
    return { ok: true, tableCodes: [] as string[], cleared: true };
  },
});

/**
 * Tự động nhả khóa tạm bàn sau đúng 10 phút nếu khách chưa hoàn tất đặt bàn.
 */
export const releaseExpiredCheckoutHold = internalMutation({
  args: { holdKey: v.string() },
  handler: async (ctx, { holdKey }) => {
    const now = Date.now();
    const hold = await ctx.db
      .query("checkoutHolds")
      .withIndex("by_holdKey", (q) => q.eq("holdKey", holdKey))
      .unique();
    if (!hold) return;
    if (hold.holdUntil > now) return;

    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", holdKey))
      .collect();
    for (const lk of locks) {
      if (lk.status === "holding") await ctx.db.delete(lk._id);
    }
    await ctx.db.delete(hold._id);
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

async function readPublicBookingSettings(ctx: QueryCtx | MutationCtx): Promise<{
  allowFbOrdering: boolean;
  minDepositPerTable: number;
  autoConfirmPayment: boolean;
}> {
  const settingsRow = await ctx.db
    .query("siteConfig")
    .withIndex("by_key", (q) => q.eq("key", "settings"))
    .unique();
  const raw =
    settingsRow &&
    typeof settingsRow.value === "object" &&
    settingsRow.value !== null
      ? (settingsRow.value as {
          allowFbOrdering?: unknown;
          minDepositPerTable?: unknown;
          autoConfirmPayment?: unknown;
        })
      : {};
  const allowFbOrdering = raw.allowFbOrdering !== false;
  const parsedMin = Number(raw.minDepositPerTable);
  const minDepositPerTable =
    raw.minDepositPerTable !== undefined &&
    raw.minDepositPerTable !== null &&
    Number.isFinite(parsedMin) &&
    parsedMin >= 0
      ? Math.round(parsedMin)
      : DEFAULT_MIN_DEPOSIT_PER_TABLE;
  const autoConfirmPayment = raw.autoConfirmPayment === true;
  return { allowFbOrdering, minDepositPerTable, autoConfirmPayment };
}

async function resolveEffectiveOrderStatus(
  ctx: QueryCtx,
  order: {
    orderCode: string;
    status: "PENDING" | "PAID" | "EXPIRED" | "CANCELLED";
    tableCodes: string[];
    holdUntil: number;
  },
  now: number
): Promise<"PENDING" | "PAID" | "EXPIRED" | "CANCELLED"> {
  if (order.status === "PAID") return "PAID";
  if (order.tableCodes.length > 0) {
    const orderLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", order.orderCode))
      .collect();
    const reservedCodes = new Set(
      orderLocks
        .filter((lk) => lk.status === "reserved")
        .map((lk) => lk.tableCode)
    );
    if (order.tableCodes.every((code) => reservedCodes.has(code))) {
      return "PAID";
    }
  }
  if (
    order.status === "PENDING" &&
    order.tableCodes.length > 0 &&
    order.holdUntil > 0 &&
    order.holdUntil <= now
  ) {
    return "EXPIRED";
  }
  return order.status;
}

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
    const effectiveStatus = await resolveEffectiveOrderStatus(ctx, order, now);

    return {
      orderCode: order.orderCode,
      date: order.date,
      timeFrame: order.timeFrame,
      arrivalTime: order.arrivalTime,
      tableCodes: order.tableCodes,
      status: effectiveStatus,
      payableAmount: order.payableAmount,
      netAmount: order.netAmount,
      holdUntil: order.holdUntil,
      createdAt: order._creationTime,
      bankVerifiedAt: order.bankVerifiedAt,
      paymentIssue: order.paymentIssue,
      serverNow: now,
    };
  },
});

/**
 * Tra cứu trạng thái tối giản (không chứa dữ liệu cá nhân PII) dành cho các đơn cũ chưa lưu orderSecret cục bộ.
 * Yêu cầu khớp đồng thời orderCode và ngày đặt (date).
 */
export const getOrderBasicStatus = query({
  args: {
    orderCode: v.string(),
    date: v.string(),
  },
  handler: async (ctx, { orderCode, date }) => {
    const trimmedCode = orderCode.trim();
    const trimmedDate = date.trim();
    if (!trimmedCode || !trimmedDate) return null;

    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", trimmedCode))
      .unique();
    if (!order || order.date !== trimmedDate) return null;

    const now = Date.now();
    const effectiveStatus = await resolveEffectiveOrderStatus(ctx, order, now);

    return {
      orderCode: order.orderCode,
      date: order.date,
      timeFrame: order.timeFrame,
      arrivalTime: order.arrivalTime,
      status: effectiveStatus,
      payableAmount: order.payableAmount,
      holdUntil: order.holdUntil,
      createdAt: order._creationTime,
      bankVerifiedAt: order.bankVerifiedAt,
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
    timeFrame: v.optional(TIME_FRAME_VALIDATOR),
    arrivalTime: v.optional(v.string()),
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
    holdToken: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const now = Date.now();
    // Không áp dụng đếm ngược 10 phút chờ admin xác nhận sau khi khách đã hoàn tất đặt bàn
    const postOrderHoldUntil = 0;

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
          createdAt: existingOrder._creationTime,
          idempotentReplay: true,
        };
      }
    }

    const bookingSettings = await readPublicBookingSettings(ctx);
    if (!bookingSettings.allowFbOrdering && args.addons.length > 0) {
      throw new ConvexError("FB_ORDERING_DISABLED");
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
    const antiSpamCutoff = now - 24 * 60 * 60 * 1000;
    for (const o of [...pendingByPhone, ...pendingByEmail]) {
      const isActivePending =
        (o.holdUntil === 0 && o._creationTime > antiSpamCutoff) ||
        o.holdUntil > now;
      if (isActivePending) {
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
    const [tablesCfgRow, zonesCfgRow] = await Promise.all([
      ctx.db
        .query("siteConfig")
        .withIndex("by_key", (q) => q.eq("key", "tables"))
        .unique(),
      ctx.db
        .query("siteConfig")
        .withIndex("by_key", (q) => q.eq("key", "zones"))
        .unique(),
    ]);
    const tableCfgByCode = new Map<
      string,
      { zone?: string; depositPrice?: number }
    >();
    if (tablesCfgRow && Array.isArray(tablesCfgRow.value)) {
      for (const raw of tablesCfgRow.value) {
        if (!raw || typeof raw !== "object") continue;
        const t = raw as { id?: unknown; zone?: unknown; depositPrice?: unknown };
        if (typeof t.id !== "string") continue;
        const dep = Number(t.depositPrice);
        tableCfgByCode.set(t.id.trim().toUpperCase(), {
          zone: typeof t.zone === "string" ? t.zone : undefined,
          depositPrice:
            t.depositPrice != null && Number.isFinite(dep) && dep >= 0
              ? Math.round(dep)
              : undefined,
        });
      }
    }
    const zonesCfgObj =
      zonesCfgRow &&
      typeof zonesCfgRow.value === "object" &&
      zonesCfgRow.value !== null
        ? (zonesCfgRow.value as Record<string, { depositPrice?: unknown }>)
        : {};

    const frame: TimeFrameId = args.timeFrame || "B";
    const cleanArrivalTime = args.arrivalTime?.trim().slice(0, 16) || undefined;
    if (isFrameEndedVietnam(dateStr, frame, now)) {
      throw new ConvexError("TIME_FRAME_ENDED");
    }

    // Kiểm tra phiên tạm giữ 10 phút của chính khách (nếu có) để chuyển quyền sang đơn chính thức
    let ownCheckoutHold = null;
    const cleanHoldToken = args.holdToken?.trim();
    if (cleanHoldToken) {
      const foundHold = await ctx.db
        .query("checkoutHolds")
        .withIndex("by_holdToken", (q) => q.eq("holdToken", cleanHoldToken))
        .unique();
      if (
        foundHold &&
        foundHold.date === dateStr &&
        (foundHold.timeFrame || "B") === frame
      ) {
        ownCheckoutHold = foundHold;
      }
    }
    const ownHoldKey = ownCheckoutHold?.holdKey || null;

    let tableDepositSubtotal = 0;
    for (const code of uniqueTableCodes) {
      const tb = await ctx.db
        .query("tables")
        .withIndex("by_code", (q) => q.eq("tableCode", code))
        .unique();
      if (!tb) throw new ConvexError("TABLE_NOT_FOUND");

      const cfgTb = tableCfgByCode.get(code);
      const zoneId = cfgTb?.zone || tb.zone;
      const rawZoneDep = zonesCfgObj[zoneId]?.depositPrice;
      const zoneDep =
        rawZoneDep != null && Number.isFinite(Number(rawZoneDep)) && Number(rawZoneDep) >= 0
          ? Math.round(Number(rawZoneDep))
          : undefined;
      const effectiveTableDeposit =
        cfgTb?.depositPrice !== undefined
          ? cfgTb.depositPrice
          : zoneDep !== undefined
            ? zoneDep
            : tb.depositPrice !== undefined
              ? Math.max(0, Math.round(tb.depositPrice))
              : bookingSettings.minDepositPerTable;

      tableDepositSubtotal += effectiveTableDeposit;

      const existingLocks = await ctx.db
        .query("tableLocks")
        .withIndex("by_date_table", (q) =>
          q.eq("date", dateStr).eq("tableCode", code)
        )
        .collect();

      for (const existingLock of existingLocks) {
        if (ownHoldKey && existingLock.orderCode === ownHoldKey) {
          await ctx.db.delete(existingLock._id);
          continue;
        }
        if (!doesLockOverlapFrame(existingLock.timeFrame, frame)) {
          continue;
        }
        if (!isExpiredTableLock(existingLock, now)) {
          throw new ConvexError(`TABLE_UNAVAILABLE:${code}`);
        }
        await ctx.db.delete(existingLock._id);
      }
    }

    // Dọn dẹp phiên giữ chỗ checkout sau khi đã nhận toàn bộ bàn hợp lệ
    if (ownCheckoutHold) {
      const leftoverHoldLocks = await ctx.db
        .query("tableLocks")
        .withIndex("by_order", (q) => q.eq("orderCode", ownCheckoutHold.holdKey))
        .collect();
      for (const lk of leftoverHoldLocks) {
        await ctx.db.delete(lk._id);
      }
      await ctx.db.delete(ownCheckoutHold._id);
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
    const grossAmount = tableDepositSubtotal + fbSubtotal;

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
    const payableAmount = netAmount;

    const orderCode = generateOrderCode(now);
    const orderSecret = randomHex(24);

    // 3. Atomic Write Locks + Pending Order (theo đúng khung giờ A/B/C, không hẹn giờ tự hủy sau khi đặt)
    for (const code of uniqueTableCodes) {
      await ctx.db.insert("tableLocks", {
        date: dateStr,
        tableCode: code,
        timeFrame: frame,
        status: "holding",
        orderCode,
        holdUntil: undefined,
      });
    }

    await ctx.db.insert("orders", {
      orderCode,
      date: dateStr,
      timeFrame: frame,
      arrivalTime: cleanArrivalTime,
      tableCodes: uniqueTableCodes,
      addons: normalizedAddons,
      guestName,
      guestPhone,
      guestEmail,
      depositPercent: 100,
      grossAmount,
      discountAmount,
      netAmount,
      payableAmount,
      status: "PENDING",
      holdUntil: postOrderHoldUntil,
      privacyConsentAt: args.privacyConsentAt ?? now,
      idempotencyKey: idempKey || undefined,
      orderSecret,
    });

    await writeBookingAudit(ctx, {
      action: "ORDER_CREATED",
      orderCode,
      date: dateStr,
      actor: `guest:${guestEmail}`,
      details: `frame=${frame}${cleanArrivalTime ? `; arrival=${cleanArrivalTime}` : ""}; tables=${uniqueTableCodes.join(",")}; payable=${payableAmount}`,
    });

    return {
      orderCode,
      payableAmount,
      netAmount,
      holdUntil: postOrderHoldUntil,
      timeFrame: frame,
      arrivalTime: cleanArrivalTime,
      status: "PENDING",
      orderSecret,
      createdAt: now,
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
    timeFrame: v.optional(TIME_FRAME_VALIDATOR),
    arrivalTime: v.optional(v.string()),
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
    holdToken: v.optional(v.string()),
    turnstileToken: v.optional(v.string()),
  },
  handler: async (ctx, args): Promise<{
    orderCode: string;
    payableAmount: number;
    netAmount: number;
    holdUntil: number;
    status: string;
    timeFrame?: string;
    arrivalTime?: string;
    orderSecret?: string;
    createdAt?: number;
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
    source: v.optional(v.string()),
  },
  handler: async (ctx, { orderCode, gatewayTxnRef, paidAmount, source }) => {
    const now = Date.now();
    const actor = source || "webhook:payment-ipn";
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
          actor,
          details: `txn=${cleanTxn} already used by ${dupTxnOrder.orderCode}`,
        });
        return { ok: false, reason: "DUPLICATE_TXN_REF" };
      }
    }

    // 1. Strict Real-Money Inflow Verification: require verified amount >= payableAmount
    if (
      typeof paidAmount !== "number" ||
      !Number.isFinite(paidAmount) ||
      paidAmount <= 0
    ) {
      await writeBookingAudit(ctx, {
        action: "PAYMENT_UNVERIFIED_AMOUNT",
        orderCode,
        date: order.date,
        actor,
        details: `missingOrInvalidAmount; txn=${txnRef}`,
      });
      return { ok: false, reason: "MISSING_VERIFIED_AMOUNT" };
    }

    if (paidAmount < order.payableAmount) {
      await ctx.db.patch(order._id, {
        paidAmount,
        gatewayTxnRef: txnRef,
        bankVerifiedAt: now,
        paymentIssue: "UNDERPAID",
      });
      await writeBookingAudit(ctx, {
        action: "IPN_UNDERPAID",
        orderCode,
        date: order.date,
        actor,
        details: `received=${paidAmount}; expected=${order.payableAmount}; txn=${txnRef}`,
      });
      return {
        ok: false,
        reason: "UNDERPAID",
        received: paidAmount,
        expected: order.payableAmount,
      };
    }

    // 1b. Check Admin Toggle `settings.autoConfirmPayment`
    const bookingSettings = await readPublicBookingSettings(ctx);
    if (!bookingSettings.autoConfirmPayment) {
      await ctx.db.patch(order._id, {
        paidAmount,
        gatewayTxnRef: txnRef,
        bankVerifiedAt: now,
        paymentIssue: "AWAITING_MANUAL_APPROVAL",
      });
      await writeBookingAudit(ctx, {
        action: "BANK_PAYMENT_RECEIVED_AWAITING_ADMIN",
        orderCode,
        date: order.date,
        actor,
        details: `received=${paidAmount}; txn=${txnRef}; autoConfirm=OFF`,
      });
      return {
        ok: true,
        awaitingManualApproval: true,
        orderCode,
        paidAmount,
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
          if (!doesLockOverlapFrame(existing.timeFrame, order.timeFrame)) {
            continue;
          }
          if (isExpiredTableLock(existing, now)) {
            expiredLocksToDelete.push(existing._id);
          } else if (!conflictTables.includes(code)) {
            conflictTables.push(code);
          }
        }
      }
    }

    if (conflictTables.length > 0) {
      await ctx.db.patch(order._id, {
        paidAmount,
        gatewayTxnRef: txnRef,
        bankVerifiedAt: now,
        paymentIssue: "LATE_PAID_CONFLICT",
      });
      await writeBookingAudit(ctx, {
        action: "IPN_LATE_PAYMENT_CONFLICT",
        orderCode,
        date: order.date,
        actor,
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
      paidAmount,
      bankVerifiedAt: now,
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
          timeFrame: order.timeFrame,
          status: "reserved",
          orderCode,
          holdUntil: undefined,
        });
      }
    }

    await writeBookingAudit(ctx, {
      action: wasLateRecovery
        ? "AUTO_PAYMENT_LATE_RECOVERED"
        : "AUTO_PAYMENT_CONFIRMED_BY_BANK",
      orderCode,
      date: order.date,
      actor,
      details: `paidAmount=${paidAmount}; txn=${txnRef}`,
    });

    return { ok: true, orderCode, recovered: wasLateRecovery, autoConfirmed: true };
  },
});

// ============================================================================
// REAL-TIME BANK TRANSFER VERIFICATION PIPELINE (POLLING + ON-DEMAND CHECK)
// ============================================================================

export const getPendingOrdersForBankCheck = internalQuery({
  args: {},
  handler: async (ctx) => {
    const settings = await readPublicBookingSettings(ctx);
    const now = Date.now();
    const pending = await ctx.db
      .query("orders")
      .withIndex("by_status", (q) => q.eq("status", "PENDING"))
      .collect();
    const bankCheckCutoff = now - 48 * 60 * 60 * 1000;
    const eligible = pending
      .filter(
        (o) =>
          ((o.holdUntil === 0 && o._creationTime > bankCheckCutoff) ||
            o.holdUntil + 5 * 60 * 1000 > now) &&
          o.paymentIssue !== "AWAITING_MANUAL_APPROVAL"
      )
      .slice(0, 50)
      .map((o) => ({
        orderCode: o.orderCode,
        payableAmount: o.payableAmount,
        date: o.date,
      }));
    return {
      autoConfirmPayment: settings.autoConfirmPayment,
      orders: eligible,
    };
  },
});

export const getGuestOrderForBankCheck = internalQuery({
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
    const settings = await readPublicBookingSettings(ctx);
    const effectiveStatus = await resolveEffectiveOrderStatus(
      ctx,
      order,
      Date.now()
    );
    return {
      orderCode: order.orderCode,
      status: effectiveStatus,
      payableAmount: order.payableAmount,
      autoConfirmPayment: settings.autoConfirmPayment,
      paymentIssue: order.paymentIssue,
    };
  },
});

type NormalizedBankTxn = {
  content: string;
  amountIn: number;
  txnRef: string;
};

async function fetchRecentBankTransactions(): Promise<{
  configured: boolean;
  error?: string;
  transactions: NormalizedBankTxn[];
}> {
  const apiUrl = (process.env.BANK_CHECK_API_URL || "").trim();
  const apiKey = (process.env.BANK_CHECK_API_KEY || "").trim();
  if (!apiUrl || !apiKey) {
    return { configured: false, transactions: [] };
  }
  const authScheme = (process.env.BANK_CHECK_API_AUTH_SCHEME || "Bearer").trim();
  try {
    const res = await fetch(apiUrl, {
      method: "GET",
      headers: {
        Authorization: `${authScheme} ${apiKey}`,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) {
      return { configured: true, error: `HTTP_${res.status}`, transactions: [] };
    }
    const json = (await res.json()) as Record<string, unknown>;
    const rawList: unknown[] = Array.isArray(json)
      ? json
      : Array.isArray(json.transactions)
        ? json.transactions
        : Array.isArray((json.data as Record<string, unknown> | undefined)?.records)
          ? ((json.data as Record<string, unknown>).records as unknown[])
          : Array.isArray(json.data)
            ? json.data
            : Array.isArray(json.items)
              ? json.items
              : [];

    const transactions: NormalizedBankTxn[] = [];
    for (const raw of rawList) {
      if (!raw || typeof raw !== "object") continue;
      const rec = raw as Record<string, unknown>;
      const transferType = String(rec.transferType ?? rec.type ?? "").toLowerCase();
      if (transferType === "out" || transferType === "debit") continue;

      const amountInRaw =
        rec.amount_in ??
        rec.transferAmount ??
        rec.creditAmount ??
        rec.amount ??
        0;
      const amountIn = Number(amountInRaw);
      if (!Number.isFinite(amountIn) || amountIn <= 0) continue;

      const content = String(
        rec.transaction_content ??
          rec.content ??
          rec.description ??
          rec.memo ??
          ""
      ).trim();
      if (!content) continue;

      const txnRef =
        String(
          rec.reference_number ??
            rec.referenceCode ??
            rec.tid ??
            rec.transactionId ??
            rec.id ??
            ""
        ).trim() || `BANK-${Date.now()}`;

      transactions.push({ content, amountIn, txnRef });
    }
    return { configured: true, transactions };
  } catch (err) {
    return {
      configured: true,
      error: String(err instanceof Error ? err.message : err),
      transactions: [],
    };
  }
}

function findMatchingIncomingTransfer(
  transactions: NormalizedBankTxn[],
  orderCode: string
): NormalizedBankTxn | null {
  const upperCode = orderCode.trim().toUpperCase();
  const compactCode = upperCode.replace(/[^A-Z0-9]/g, "");
  if (compactCode.length < 10) return null;

  let best: NormalizedBankTxn | null = null;
  for (const tx of transactions) {
    const upperContent = tx.content.toUpperCase();
    const compactContent = upperContent.replace(/[^A-Z0-9]/g, "");
    if (
      upperContent.includes(upperCode) ||
      compactContent.includes(compactCode)
    ) {
      if (!best || tx.amountIn > best.amountIn) {
        best = tx;
      }
    }
  }
  return best;
}

/**
 * Cron chạy mỗi 1 phút: chỉ khi Admin bật `autoConfirmPayment` VÀ đã cấu hình
 * `BANK_CHECK_API_URL` + `BANK_CHECK_API_KEY`, hệ thống mới gọi API sao kê ngân hàng
 * đối soát tiền về thực tế (đúng mã đơn + đủ tiền cọc) rồi mới tự động khóa bàn PAID.
 */
export const pollPendingBankTransfers = internalAction({
  args: {},
  handler: async (
    ctx
  ): Promise<{ checked: number; confirmed: number; skipped?: boolean }> => {
    const state = await ctx.runQuery(
      internal.bookings.getPendingOrdersForBankCheck,
      {}
    );
    if (!state.autoConfirmPayment || state.orders.length === 0) {
      return { checked: 0, confirmed: 0, skipped: true };
    }

    const bankRes = await fetchRecentBankTransactions();
    if (!bankRes.configured || bankRes.transactions.length === 0) {
      return { checked: state.orders.length, confirmed: 0, skipped: !bankRes.configured };
    }

    let confirmed = 0;
    for (const order of state.orders) {
      const matched = findMatchingIncomingTransfer(
        bankRes.transactions,
        order.orderCode
      );
      if (!matched) continue;
      const res = await ctx.runMutation(internal.bookings.markOrderPaid, {
        orderCode: order.orderCode,
        gatewayTxnRef: matched.txnRef,
        paidAmount: matched.amountIn,
        source: "bank-api-poll",
      });
      if (res && (res as { autoConfirmed?: boolean }).autoConfirmed) {
        confirmed++;
      }
    }
    return { checked: state.orders.length, confirmed };
  },
});

/**
 * Khách bấm "Kiểm tra tiền về" trên vé QR: xác thực bằng orderCode + orderSecret,
 * kiểm tra trực tiếp sao kê ngân hàng thực tế trước khi xác nhận & khóa bàn.
 */
export const checkMyOrderPayment = action({
  args: {
    orderCode: v.string(),
    orderSecret: v.string(),
  },
  handler: async (
    ctx,
    { orderCode, orderSecret }
  ): Promise<{
    paid: boolean;
    status: string;
    reason?: string;
    autoConfirmEnabled?: boolean;
  }> => {
    const info = await ctx.runQuery(
      internal.bookings.getGuestOrderForBankCheck,
      { orderCode, orderSecret }
    );
    if (!info) throw new ConvexError("UNAUTHORIZED");
    if (info.status === "PAID") {
      return {
        paid: true,
        status: "PAID",
        autoConfirmEnabled: info.autoConfirmPayment,
      };
    }

    const bankRes = await fetchRecentBankTransactions();
    if (!bankRes.configured) {
      return {
        paid: false,
        status: info.status,
        reason: "BANK_API_NOT_CONFIGURED",
        autoConfirmEnabled: info.autoConfirmPayment,
      };
    }
    if (bankRes.error) {
      return {
        paid: false,
        status: info.status,
        reason: "BANK_API_UNAVAILABLE",
        autoConfirmEnabled: info.autoConfirmPayment,
      };
    }

    const matched = findMatchingIncomingTransfer(
      bankRes.transactions,
      info.orderCode
    );
    if (!matched) {
      return {
        paid: false,
        status: info.status,
        reason: "TRANSFER_NOT_RECEIVED_YET",
        autoConfirmEnabled: info.autoConfirmPayment,
      };
    }

    const res = (await ctx.runMutation(internal.bookings.markOrderPaid, {
      orderCode: info.orderCode,
      gatewayTxnRef: matched.txnRef,
      paidAmount: matched.amountIn,
      source: "bank-api-guest-check",
    })) as {
      ok?: boolean;
      autoConfirmed?: boolean;
      awaitingManualApproval?: boolean;
      reason?: string;
    };

    if (res.autoConfirmed) {
      return {
        paid: true,
        status: "PAID",
        autoConfirmEnabled: true,
      };
    }
    if (res.awaitingManualApproval) {
      return {
        paid: false,
        status: info.status,
        reason: "AWAITING_MANUAL_APPROVAL",
        autoConfirmEnabled: false,
      };
    }
    return {
      paid: false,
      status: info.status,
      reason: res.reason || "TRANSFER_NOT_CONFIRMED",
      autoConfirmEnabled: info.autoConfirmPayment,
    };
  },
});

export const releaseExpiredOrder = internalMutation({
  args: { orderCode: v.string() },
  handler: async (ctx, { orderCode }) => {
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (
      !order ||
      order.status !== "PENDING" ||
      order.paymentIssue === "AWAITING_MANUAL_APPROVAL"
    ) {
      return;
    }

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
    // Chỉ dọn các phiên tạm giữ có hẹn giờ holdUntil > 0 đã quá hạn (không đụng đơn đã đặt có holdUntil = undefined)
    const expiredLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_status_expiry", (q) =>
        q.eq("status", "holding").gt("holdUntil", 0).lte("holdUntil", now)
      )
      .collect();

    const affectedOrders = new Set<string>();
    for (const lk of expiredLocks) {
      affectedOrders.add(lk.orderCode);
      await ctx.db.delete(lk._id);
    }

    // Dọn các checkoutHolds đã hết hạn 10 phút
    const expiredCheckoutHolds = await ctx.db
      .query("checkoutHolds")
      .withIndex("by_holdUntil", (q) => q.lte("holdUntil", now))
      .collect();
    for (const h of expiredCheckoutHolds) {
      const holdLocks = await ctx.db
        .query("tableLocks")
        .withIndex("by_order", (q) => q.eq("orderCode", h.holdKey))
        .collect();
      for (const lk of holdLocks) {
        if (lk.status === "holding") await ctx.db.delete(lk._id);
      }
      await ctx.db.delete(h._id);
    }

    for (const orderCode of affectedOrders) {
      if (orderCode.startsWith("HOLD-")) continue;
      const order = await ctx.db
        .query("orders")
        .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
        .unique();
      if (
        order &&
        order.status === "PENDING" &&
        order.holdUntil > 0 &&
        order.paymentIssue !== "AWAITING_MANUAL_APPROVAL"
      ) {
        await ctx.db.patch(order._id, { status: "EXPIRED" });
      }
    }

    return {
      cleanedLocks: expiredLocks.length,
      cleanedCheckoutHolds: expiredCheckoutHolds.length,
    };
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
