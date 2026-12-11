import { query, mutation, MutationCtx, QueryCtx } from "./_generated/server";
import { v, ConvexError } from "convex/values";

const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const HOLD_TTL_MS = 10 * 60 * 1000; // 10 minutes
const DEFAULT_ADMIN_USERNAME = "admin";
const DEFAULT_ADMIN_PASSWORD = process.env.ADMIN_INIT_PASSWORD || "Columbo@2026";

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

async function hashPassword(salt: string, password: string): Promise<string> {
  const data = new TextEncoder().encode(`${salt}:${password}:columbo-admin-v1`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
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

async function ensureDefaultAdminExists(ctx: MutationCtx) {
  const anyAdmin = await ctx.db.query("adminUsers").first();
  if (anyAdmin) return;
  const salt = randomHex(16);
  const passwordHash = await hashPassword(salt, DEFAULT_ADMIN_PASSWORD);
  await ctx.db.insert("adminUsers", {
    username: DEFAULT_ADMIN_USERNAME,
    displayName: "Quản trị Columbo Beach",
    role: "owner",
    salt,
    passwordHash,
    createdAt: Date.now(),
  });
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
    await ensureDefaultAdminExists(ctx);

    const normalizedUser = username.trim().toLowerCase();
    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", normalizedUser))
      .unique();

    if (!user) throw new ConvexError("INVALID_CREDENTIALS");

    const candidateHash = await hashPassword(user.salt, password);
    if (!constantTimeEqual(candidateHash, user.passwordHash)) {
      throw new ConvexError("INVALID_CREDENTIALS");
    }

    const now = Date.now();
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
    if (newPassword.trim().length < 6) {
      throw new ConvexError("PASSWORD_TOO_SHORT");
    }

    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", session.username))
      .unique();
    if (!user) throw new ConvexError("UNAUTHORIZED");

    const currentHash = await hashPassword(user.salt, currentPassword);
    if (!constantTimeEqual(currentHash, user.passwordHash)) {
      throw new ConvexError("WRONG_CURRENT_PASSWORD");
    }

    const newSalt = randomHex(16);
    const newHash = await hashPassword(newSalt, newPassword);
    await ctx.db.patch(user._id, {
      salt: newSalt,
      passwordHash: newHash,
    });
    return { ok: true };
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

    const [configRows, allLocks, allOrders] = await Promise.all([
      ctx.db.query("siteConfig").collect(),
      ctx.db.query("tableLocks").collect(),
      ctx.db.query("orders").collect(),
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
    for (const lk of allLocks) {
      const isExpiredHold =
        lk.status === "holding" && (lk.holdUntil ?? 0) <= now;
      if (isExpiredHold) continue;
      if (!statusesByDate[lk.date]) statusesByDate[lk.date] = {};
      statusesByDate[lk.date][lk.tableCode] = lk.status;
    }

    const sortedOrders = allOrders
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
        status: o.status,
        gatewayTxnRef: o.gatewayTxnRef,
        holdUntil: o.holdUntil,
        createdAt: o._creationTime,
      }));

    return {
      date,
      dateStatuses: statusesByDate[date] || {},
      statusesByDate,
      orders: sortedOrders,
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
        orderCode: `ADMIN-${session.username}-${now}`,
        holdUntil,
      });
    }

    return { date, tableCode, status };
  },
});

export const updateOrderStatus = mutation({
  args: {
    token: v.string(),
    orderCode: v.string(),
    status: v.union(v.literal("PAID"), v.literal("EXPIRED")),
  },
  handler: async (ctx, { token, orderCode, status }) => {
    const session = await requireAdminSession(ctx, token);
    const order = await ctx.db
      .query("orders")
      .withIndex("by_orderCode", (q) => q.eq("orderCode", orderCode))
      .unique();
    if (!order) throw new ConvexError("ORDER_NOT_FOUND");

    await ctx.db.patch(order._id, {
      status,
      gatewayTxnRef:
        status === "PAID"
          ? order.gatewayTxnRef || `ADMIN-${session.username}-${Date.now()}`
          : order.gatewayTxnRef,
    });

    const locks = await ctx.db
      .query("tableLocks")
      .withIndex("by_order", (q) => q.eq("orderCode", orderCode))
      .collect();

    if (status === "EXPIRED") {
      for (const lk of locks) {
        await ctx.db.delete(lk._id);
      }
    } else if (status === "PAID") {
      if (locks.length > 0) {
        for (const lk of locks) {
          await ctx.db.patch(lk._id, {
            status: "reserved",
            holdUntil: undefined,
          });
        }
      } else {
        for (const code of order.tableCodes) {
          const existing = await ctx.db
            .query("tableLocks")
            .withIndex("by_date_table", (q) =>
              q.eq("date", order.date).eq("tableCode", code)
            )
            .unique();
          if (existing) {
            await ctx.db.patch(existing._id, {
              status: "reserved",
              orderCode,
              holdUntil: undefined,
            });
          } else {
            await ctx.db.insert("tableLocks", {
              date: order.date,
              tableCode: code,
              status: "reserved",
              orderCode,
              holdUntil: undefined,
            });
          }
        }
      }
    }

    return { ok: true, orderCode, status };
  },
});
