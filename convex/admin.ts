import {
  query,
  mutation,
  internalMutation,
  MutationCtx,
  QueryCtx,
} from "./_generated/server";
import { v, ConvexError } from "convex/values";

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const HOLD_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_FAILED_LOGINS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes
const PBKDF2_ITERATIONS = 100000;
const DEFAULT_ADMIN_USERNAME = "admin";
const VIETNAM_OFFSET_MS = 7 * 60 * 60 * 1000;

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

async function writeAdminAudit(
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

const ALLOWED_CONFIG_KEYS = new Set([
  "tables",
  "zones",
  "promos",
  "promoPins",
  "tickets",
  "fbAddons",
  "settings",
]);

function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPasswordLegacyV1(
  salt: string,
  password: string
): Promise<string> {
  const data = new TextEncoder().encode(`${salt}:${password}:columbo-admin-v1`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPasswordPbkdf2(
  salt: string,
  password: string,
  iterations = PBKDF2_ITERATIONS
): Promise<string> {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode(`${salt}:columbo-admin-v2`),
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  const hex = Array.from(new Uint8Array(derivedBits))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `pbkdf2_sha256$${iterations}$${hex}`;
}

async function verifyPassword(
  salt: string,
  password: string,
  storedHash: string
): Promise<{ valid: boolean; needsUpgrade: boolean }> {
  if (storedHash.startsWith("pbkdf2_sha256$")) {
    const parts = storedHash.split("$");
    const iter = Number(parts[1]) || PBKDF2_ITERATIONS;
    const candidate = await hashPasswordPbkdf2(salt, password, iter);
    return {
      valid: constantTimeEqual(candidate, storedHash),
      needsUpgrade: iter < PBKDF2_ITERATIONS,
    };
  }
  const legacyCandidate = await hashPasswordLegacyV1(salt, password);
  const valid = constantTimeEqual(legacyCandidate, storedHash);
  return { valid, needsUpgrade: valid };
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function ensureDefaultAdminExists(ctx: MutationCtx) {
  const anyAdmin = await ctx.db.query("adminUsers").first();
  if (anyAdmin) return;
  const initPassword = (process.env.ADMIN_INIT_PASSWORD || "").trim();
  if (!initPassword || initPassword.length < 8) {
    throw new ConvexError("ADMIN_NOT_INITIALIZED");
  }
  const salt = randomHex(16);
  const passwordHash = await hashPasswordPbkdf2(salt, initPassword);
  await ctx.db.insert("adminUsers", {
    username: DEFAULT_ADMIN_USERNAME,
    displayName: "Quản trị Columbo Beach",
    role: "owner",
    salt,
    passwordHash,
    createdAt: Date.now(),
  });
}

async function recordFailedLoginAttempt(
  ctx: MutationCtx,
  normalizedUser: string,
  now: number
) {
  const existing = await ctx.db
    .query("adminLoginAttempts")
    .withIndex("by_username", (q) => q.eq("username", normalizedUser))
    .unique();

  if (!existing) {
    await ctx.db.insert("adminLoginAttempts", {
      username: normalizedUser,
      failedCount: 1,
      windowStart: now,
    });
    return;
  }

  const windowExpired = now - existing.windowStart > LOGIN_WINDOW_MS;
  const nextCount = windowExpired ? 1 : existing.failedCount + 1;
  const nextWindowStart = windowExpired ? now : existing.windowStart;
  const lockedUntil =
    nextCount >= MAX_FAILED_LOGINS ? now + LOCKOUT_DURATION_MS : undefined;

  await ctx.db.patch(existing._id, {
    failedCount: nextCount,
    windowStart: nextWindowStart,
    lockedUntil,
  });
}

async function clearLoginAttempts(ctx: MutationCtx, normalizedUser: string) {
  const existing = await ctx.db
    .query("adminLoginAttempts")
    .withIndex("by_username", (q) => q.eq("username", normalizedUser))
    .unique();
  if (existing) await ctx.db.delete(existing._id);
}

async function requireAdminSession(
  ctx: QueryCtx | MutationCtx,
  token: string
) {
  const trimmed = (token || "").trim();
  if (!trimmed) throw new ConvexError("UNAUTHORIZED");
  const session = await ctx.db
    .query("adminSessions")
    .withIndex("by_token", (q) => q.eq("token", trimmed))
    .unique();
  if (!session || session.expiresAt <= Date.now()) {
    throw new ConvexError("SESSION_EXPIRED");
  }
  return session;
}

async function syncConvexTablesFromConfig(
  ctx: MutationCtx,
  tablesValue: unknown,
  zonesValue: unknown
) {
  if (!Array.isArray(tablesValue)) return;
  const zonesObj =
    zonesValue && typeof zonesValue === "object"
      ? (zonesValue as Record<string, { minSpend?: number }>)
      : {};

  const existingRows = await ctx.db.query("tables").collect();
  const existingByCode = new Map(existingRows.map((r) => [r.tableCode, r]));
  const incomingCodes = new Set<string>();

  for (const raw of tablesValue) {
    if (!raw || typeof raw !== "object") continue;
    const tb = raw as {
      id?: string;
      zone?: string;
      minSpend?: number;
      capacity?: number;
    };
    const code = typeof tb.id === "string" ? tb.id.trim().toUpperCase() : "";
    if (!code) continue;
    incomingCodes.add(code);
  }

  if (incomingCodes.size === 0 && existingRows.length > 0) {
    throw new ConvexError("EMPTY_TABLES_CONFIG");
  }

  // Protect tables that currently have active future bookings from accidental deletion
  const removedCodes = existingRows
    .map((r) => r.tableCode)
    .filter((code) => !incomingCodes.has(code));
  if (removedCodes.length > 0) {
    const now = Date.now();
    const todayVn = getVietnamTodayIso(now);
    const futureLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_date", (q) => q.gte("date", todayVn))
      .collect();
    const removedSet = new Set(removedCodes);
    for (const lk of futureLocks) {
      if (!removedSet.has(lk.tableCode)) continue;
      const isExpiredHold =
        lk.status === "holding" && (lk.holdUntil ?? 0) <= now;
      if (!isExpiredHold) {
        throw new ConvexError(
          `TABLE_HAS_FUTURE_BOOKINGS:${lk.tableCode}:${lk.date}`
        );
      }
    }
  }

  for (const raw of tablesValue) {
    if (!raw || typeof raw !== "object") continue;
    const tb = raw as {
      id?: string;
      zone?: string;
      minSpend?: number;
      capacity?: number;
    };
    const code = typeof tb.id === "string" ? tb.id.trim().toUpperCase() : "";
    if (!code) continue;

    const zoneId = typeof tb.zone === "string" ? tb.zone : "vip";
    const zoneDefaultMinSpend = Number(zonesObj[zoneId]?.minSpend) || 2000000;
    const effectiveMinSpend =
      tb.minSpend != null && !Number.isNaN(Number(tb.minSpend))
        ? Math.max(0, Number(tb.minSpend))
        : zoneDefaultMinSpend;
    const capacity = Math.max(1, Number(tb.capacity) || 4);

    const existing = existingByCode.get(code);
    if (existing) {
      if (
        existing.zone !== zoneId ||
        existing.minSpend !== effectiveMinSpend ||
        existing.capacity !== capacity
      ) {
        await ctx.db.patch(existing._id, {
          zone: zoneId,
          minSpend: effectiveMinSpend,
          capacity,
        });
      }
    } else {
      await ctx.db.insert("tables", {
        tableCode: code,
        zone: zoneId,
        minSpend: effectiveMinSpend,
        capacity,
      });
    }
  }

  for (const row of existingRows) {
    if (!incomingCodes.has(row.tableCode)) {
      await ctx.db.delete(row._id);
    }
  }
}

// ============================================================================
// PUBLIC REAL-TIME CONFIG QUERY (SUBSCRIBED BY CUSTOMER PAGE `index.html`)
// ============================================================================

export const getPublicSiteConfig = query({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query("siteConfig").collect();
    const sections: Record<string, unknown> = {};
    let latestUpdatedAt = 0;
    for (const row of rows) {
      sections[row.key] = row.value;
      if (row.updatedAt > latestUpdatedAt) latestUpdatedAt = row.updatedAt;
    }
    return {
      hasConfig: rows.length > 0,
      updatedAt: latestUpdatedAt,
      sections,
    };
  },
});

// ============================================================================
// ADMIN AUTHENTICATION
// ============================================================================

export const login = mutation({
  args: {
    username: v.string(),
    password: v.string(),
  },
  handler: async (ctx, { username, password }) => {
    const now = Date.now();
    await ensureDefaultAdminExists(ctx);

    const normalizedUser = username.trim().toLowerCase();
    if (!normalizedUser || !password) {
      throw new ConvexError("INVALID_CREDENTIALS");
    }

    const attempt = await ctx.db
      .query("adminLoginAttempts")
      .withIndex("by_username", (q) => q.eq("username", normalizedUser))
      .unique();
    if (attempt && attempt.lockedUntil && attempt.lockedUntil > now) {
      throw new ConvexError("TOO_MANY_ATTEMPTS");
    }

    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", normalizedUser))
      .unique();

    if (!user) {
      await recordFailedLoginAttempt(ctx, normalizedUser, now);
      throw new ConvexError("INVALID_CREDENTIALS");
    }

    const verification = await verifyPassword(
      user.salt,
      password,
      user.passwordHash
    );
    if (!verification.valid) {
      await recordFailedLoginAttempt(ctx, normalizedUser, now);
      throw new ConvexError("INVALID_CREDENTIALS");
    }

    await clearLoginAttempts(ctx, normalizedUser);

    // Transparently upgrade legacy SHA-256 hashes to PBKDF2-SHA256 (100k rounds)
    if (verification.needsUpgrade) {
      const freshSalt = randomHex(16);
      const upgradedHash = await hashPasswordPbkdf2(freshSalt, password);
      await ctx.db.patch(user._id, {
        salt: freshSalt,
        passwordHash: upgradedHash,
      });
    }

    const token = randomHex(32);
    const expiresAt = now + SESSION_TTL_MS;

    await ctx.db.insert("adminSessions", {
      token,
      username: user.username,
      role: user.role,
      expiresAt,
      createdAt: now,
    });

    return {
      token,
      username: user.username,
      displayName: user.displayName,
      role: user.role,
      expiresAt,
    };
  },
});

export const verifySession = query({
  args: { token: v.string() },
  handler: async (ctx, { token }) => {
    const trimmed = (token || "").trim();
    if (!trimmed) return { valid: false };
    const session = await ctx.db
      .query("adminSessions")
      .withIndex("by_token", (q) => q.eq("token", trimmed))
      .unique();
    if (!session || session.expiresAt <= Date.now()) {
      return { valid: false };
    }
    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", session.username))
      .unique();
    return {
      valid: true,
      username: session.username,
      displayName: user?.displayName || session.username,
      role: session.role,
      expiresAt: session.expiresAt,
    };
  },
});

export const logout = mutation({
  args: { token: v.string() },
  handler: async (ctx, { token }) => {
    const trimmed = (token || "").trim();
    if (!trimmed) return { ok: true };
    const session = await ctx.db
      .query("adminSessions")
      .withIndex("by_token", (q) => q.eq("token", trimmed))
      .unique();
    if (session) await ctx.db.delete(session._id);
    return { ok: true };
  },
});

export const changePassword = mutation({
  args: {
    token: v.string(),
    currentPassword: v.string(),
    newPassword: v.string(),
  },
  handler: async (ctx, { token, currentPassword, newPassword }) => {
    const session = await requireAdminSession(ctx, token);
    if (newPassword.trim().length < 8) {
      throw new ConvexError("PASSWORD_TOO_SHORT");
    }

    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", session.username))
      .unique();
    if (!user) throw new ConvexError("UNAUTHORIZED");

    const verification = await verifyPassword(
      user.salt,
      currentPassword,
      user.passwordHash
    );
    if (!verification.valid) {
      throw new ConvexError("WRONG_CURRENT_PASSWORD");
    }

    const newSalt = randomHex(16);
    const newHash = await hashPasswordPbkdf2(newSalt, newPassword);
    await ctx.db.patch(user._id, {
      salt: newSalt,
      passwordHash: newHash,
    });

    // Revoke ALL existing admin sessions for this account and issue a fresh token
    const existingSessions = await ctx.db
      .query("adminSessions")
      .withIndex("by_username", (q) => q.eq("username", user.username))
      .collect();
    for (const s of existingSessions) {
      await ctx.db.delete(s._id);
    }

    const now = Date.now();
    const newToken = randomHex(32);
    const expiresAt = now + SESSION_TTL_MS;
    await ctx.db.insert("adminSessions", {
      token: newToken,
      username: user.username,
      role: user.role,
      expiresAt,
      createdAt: now,
    });

    return { ok: true, token: newToken, expiresAt };
  },
});

export const cleanupExpiredSessions = internalMutation({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const expiredSessions = await ctx.db
      .query("adminSessions")
      .withIndex("by_expiresAt", (q) => q.lte("expiresAt", now))
      .collect();

    for (const s of expiredSessions) {
      await ctx.db.delete(s._id);
    }

    const staleCutoff = now - 24 * 60 * 60 * 1000;
    const allAttempts = await ctx.db.query("adminLoginAttempts").collect();
    let cleanedAttempts = 0;
    for (const a of allAttempts) {
      const expiredLock = !a.lockedUntil || a.lockedUntil <= now;
      if (expiredLock && a.windowStart < staleCutoff) {
        await ctx.db.delete(a._id);
        cleanedAttempts++;
      }
    }

    return {
      cleanedSessions: expiredSessions.length,
      cleanedAttempts,
    };
  },
});

// ============================================================================
// ADMIN REAL-TIME DASHBOARD QUERY & MUTATIONS
// ============================================================================

export const getDashboardSnapshot = query({
  args: {
    token: v.string(),
    date: v.string(),
  },
  handler: async (ctx, { token, date }) => {
    await requireAdminSession(ctx, token);
    const now = Date.now();
    const todayVn = getVietnamTodayIso(now);
    const recentLockFloor = addDaysToIso(todayVn, -31);
    const lockFloor =
      isValidIsoDate(date) && date < recentLockFloor ? date : recentLockFloor;
    const selectedYear = isValidIsoDate(date)
      ? Number(date.slice(0, 4))
      : Number(todayVn.slice(0, 4));
    const currentYear = Number(todayVn.slice(0, 4));
    const orderFloorYear = Math.min(selectedYear, currentYear) - 1;
    const orderFloorDate = `${orderFloorYear}-01-01`;

    const [configRows, scopedLocks, scopedOrders, recentAuditLogs] =
      await Promise.all([
        ctx.db.query("siteConfig").collect(),
        ctx.db
          .query("tableLocks")
          .withIndex("by_date", (q) => q.gte("date", lockFloor))
          .collect(),
        ctx.db
          .query("orders")
          .withIndex("by_date", (q) => q.gte("date", orderFloorDate))
          .collect(),
        ctx.db
          .query("bookingAuditLogs")
          .withIndex("by_createdAt")
          .order("desc")
          .take(30),
      ]);

    const sections: Record<string, unknown> = {};
    let latestUpdatedAt = 0;
    for (const row of configRows) {
      sections[row.key] = row.value;
      if (row.updatedAt > latestUpdatedAt) latestUpdatedAt = row.updatedAt;
    }

    const statusesByDate: Record<
      string,
      Record<string, "holding" | "reserved">
    > = {};
    for (const lk of scopedLocks) {
      const isExpiredHold =
        lk.status === "holding" && (lk.holdUntil ?? 0) <= now;
      if (isExpiredHold) continue;
      if (!statusesByDate[lk.date]) statusesByDate[lk.date] = {};
      statusesByDate[lk.date][lk.tableCode] = lk.status;
    }

    const sortedOrders = scopedOrders
      .sort((a, b) => b._creationTime - a._creationTime)
      .map((o) => ({
        orderCode: o.orderCode,
        date: o.date,
        tableCodes: o.tableCodes,
        addons: o.addons,
        guestName: o.guestName,
        guestPhone: o.guestPhone,
        guestEmail: o.guestEmail,
        depositPercent: o.depositPercent,
        grossAmount: o.grossAmount,
        discountAmount: o.discountAmount,
        netAmount: o.netAmount,
        payableAmount: o.payableAmount,
        paidAmount: o.paidAmount,
        paymentIssue: o.paymentIssue,
        status: o.status,
        gatewayTxnRef: o.gatewayTxnRef,
        holdUntil: o.holdUntil,
        cancelledAt: o.cancelledAt,
        createdAt: o._creationTime,
      }));

    return {
      date,
      dateStatuses: statusesByDate[date] || {},
      statusesByDate,
      orders: sortedOrders,
      auditLogs: recentAuditLogs,
      sections,
      updatedAt: latestUpdatedAt,
    };
  },
});

export const seedSiteConfigIfEmpty = mutation({
  args: {
    token: v.string(),
    sections: v.record(v.string(), v.any()),
  },
  handler: async (ctx, { token, sections }) => {
    const session = await requireAdminSession(ctx, token);
    const now = Date.now();
    let inserted = 0;

    for (const [key, value] of Object.entries(sections)) {
      if (!ALLOWED_CONFIG_KEYS.has(key)) continue;
      const existing = await ctx.db
        .query("siteConfig")
        .withIndex("by_key", (q) => q.eq("key", key))
        .unique();
      if (!existing) {
        await ctx.db.insert("siteConfig", {
          key,
          value,
          updatedAt: now,
          updatedBy: session.username,
        });
        inserted++;
      }
    }

    const existingTables = await ctx.db.query("tables").first();
    if (!existingTables && Array.isArray(sections.tables)) {
      await syncConvexTablesFromConfig(ctx, sections.tables, sections.zones);
    }

    return { inserted };
  },
});

export const saveConfigSection = mutation({
  args: {
    token: v.string(),
    key: v.string(),
    value: v.any(),
  },
  handler: async (ctx, { token, key, value }) => {
    const session = await requireAdminSession(ctx, token);
    if (!ALLOWED_CONFIG_KEYS.has(key)) {
      throw new ConvexError("INVALID_CONFIG_KEY");
    }

    const now = Date.now();
    const existing = await ctx.db
      .query("siteConfig")
      .withIndex("by_key", (q) => q.eq("key", key))
      .unique();

    if (existing) {
      await ctx.db.patch(existing._id, {
        value,
        updatedAt: now,
        updatedBy: session.username,
      });
    } else {
      await ctx.db.insert("siteConfig", {
        key,
        value,
        updatedAt: now,
        updatedBy: session.username,
      });
    }

    // Keep Convex `tables` table in sync so server-side booking validation & pricing stay exact
    if (key === "tables" || key === "zones") {
      const tablesRow =
        key === "tables"
          ? { value }
          : await ctx.db
              .query("siteConfig")
              .withIndex("by_key", (q) => q.eq("key", "tables"))
              .unique();
      const zonesRow =
        key === "zones"
          ? { value }
          : await ctx.db
              .query("siteConfig")
              .withIndex("by_key", (q) => q.eq("key", "zones"))
              .unique();
      if (tablesRow) {
        await syncConvexTablesFromConfig(ctx, tablesRow.value, zonesRow?.value);
      }
    }

    return { ok: true, key, updatedAt: now };
  },
});

export const setTableStatusAdmin = mutation({
  args: {
    token: v.string(),
    date: v.string(),
    tableCode: v.string(),
    status: v.union(
      v.literal("available"),
      v.literal("holding"),
      v.literal("reserved")
    ),
  },
  handler: async (ctx, { token, date, tableCode, status }) => {
    const session = await requireAdminSession(ctx, token);
    const dateStr = date.trim();
    const code = tableCode.trim().toUpperCase();
    if (!isValidIsoDate(dateStr)) {
      throw new ConvexError("INVALID_BOOKING_DATE");
    }
    const tableDoc = await ctx.db
      .query("tables")
      .withIndex("by_code", (q) => q.eq("tableCode", code))
      .unique();
    if (!tableDoc) {
      throw new ConvexError("TABLE_NOT_FOUND");
    }

    const existing = await ctx.db
      .query("tableLocks")
      .withIndex("by_date_table", (q) =>
        q.eq("date", dateStr).eq("tableCode", code)
      )
      .unique();

    if (status === "available") {
      if (existing) await ctx.db.delete(existing._id);
      await writeAdminAudit(ctx, {
        action: "ADMIN_TABLE_STATUS_CHANGED",
        tableCode: code,
        date: dateStr,
        orderCode: existing?.orderCode,
        actor: `admin:${session.username}`,
        details: `from=${existing?.status || "available"}; to=available`,
      });
      return { date: dateStr, tableCode: code, status: "available" };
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
        date: dateStr,
        tableCode: code,
        status,
        orderCode: `ADMIN-${session.username}-${now}`,
        holdUntil,
      });
    }

    await writeAdminAudit(ctx, {
      action: "ADMIN_TABLE_STATUS_CHANGED",
      tableCode: code,
      date: dateStr,
      orderCode: existing?.orderCode,
      actor: `admin:${session.username}`,
      details: `from=${existing?.status || "available"}; to=${status}`,
    });

    return { date: dateStr, tableCode: code, status };
  },
});

export const updateOrderStatus = mutation({
  args: {
    token: v.string(),
    orderCode: v.string(),
    status: v.union(
      v.literal("PAID"),
      v.literal("EXPIRED"),
      v.literal("CANCELLED")
    ),
  },
  handler: async (ctx, { token, orderCode, status }) => {
    const session = await requireAdminSession(ctx, token);
    const now = Date.now();
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (!order) throw new ConvexError("ORDER_NOT_FOUND");

    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", orderCode))
      .collect();

    if (status === "EXPIRED" || status === "CANCELLED") {
      await ctx.db.patch(order._id, {
        status,
        cancelledAt: status === "CANCELLED" ? now : order.cancelledAt,
      });
      for (const lk of locks) {
        await ctx.db.delete(lk._id);
      }
      await writeAdminAudit(ctx, {
        action: `ADMIN_ORDER_${status}`,
        orderCode,
        date: order.date,
        actor: `admin:${session.username}`,
        details: `tables=${order.tableCodes.join(",")}`,
      });
      return { ok: true, orderCode, status };
    }

    // status === "PAID": Atomic Conflict Guard — NEVER overwrite another order's active lock!
    const expiredLocksToDelete = [];
    for (const code of order.tableCodes) {
      const existing = await ctx.db
        .query("tableLocks")
        .withIndex("by_date_table", (q) =>
          q.eq("date", order.date).eq("tableCode", code)
        )
        .unique();
      if (existing && existing.orderCode !== orderCode) {
        const isExpiredHold =
          existing.status === "holding" && (existing.holdUntil ?? 0) <= now;
        if (isExpiredHold) {
          expiredLocksToDelete.push(existing._id);
        } else {
          throw new ConvexError(
            `TABLE_CONFLICT_ANOTHER_ORDER:${code}:${existing.orderCode}`
          );
        }
      }
    }

    for (const lockId of expiredLocksToDelete) {
      await ctx.db.delete(lockId);
    }

    await ctx.db.patch(order._id, {
      status: "PAID",
      paidAmount: order.paidAmount ?? order.payableAmount,
      paymentIssue: undefined,
      gatewayTxnRef:
        order.gatewayTxnRef || `ADMIN-${session.username}-${now}`,
    });

    const lockedSet = new Set(locks.map((l) => l.tableCode));
    for (const lk of locks) {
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

    await writeAdminAudit(ctx, {
      action: "ADMIN_ORDER_PAID",
      orderCode,
      date: order.date,
      actor: `admin:${session.username}`,
      details: `tables=${order.tableCodes.join(",")}; prevStatus=${order.status}`,
    });

    return { ok: true, orderCode, status };
  },
});
