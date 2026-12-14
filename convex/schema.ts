import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

export default defineSchema({
  tables: defineTable({
    tableCode: v.string(),
    zone: v.string(),
    minSpend: v.number(),
    depositPrice: v.optional(v.number()),
    capacity: v.number(),
  }).index("by_code", ["tableCode"]),

  tableLocks: defineTable({
    date: v.string(),
    tableCode: v.string(),
    timeFrame: v.optional(
      v.union(v.literal("A"), v.literal("B"), v.literal("C"))
    ),
    status: v.union(v.literal("holding"), v.literal("reserved")),
    orderCode: v.string(),
    holdUntil: v.optional(v.number()),
  })
    .index("by_date", ["date"])
    .index("by_date_table", ["date", "tableCode"])
    .index("by_order", ["orderCode"])
    .index("by_status_expiry", ["status", "holdUntil"]),

  checkoutHolds: defineTable({
    holdKey: v.string(),
    holdToken: v.string(),
    date: v.string(),
    timeFrame: v.optional(
      v.union(v.literal("A"), v.literal("B"), v.literal("C"))
    ),
    timeFrames: v.optional(
      v.array(v.union(v.literal("A"), v.literal("B"), v.literal("C")))
    ),
    arrivalTime: v.optional(v.string()),
    tableCodes: v.array(v.string()),
    holdUntil: v.number(),
    createdAt: v.number(),
  })
    .index("by_holdToken", ["holdToken"])
    .index("by_holdKey", ["holdKey"])
    .index("by_holdUntil", ["holdUntil"])
    .index("by_createdAt", ["createdAt"]),

  emailVerifications: defineTable({
    email: v.string(),
    salt: v.string(),
    codeHash: v.string(),
    expiresAt: v.number(),
    attempts: v.number(),
    verified: v.boolean(),
    verifiedTokenHash: v.optional(v.string()),
    verifiedExpiresAt: v.optional(v.number()),
    consumedAt: v.optional(v.number()),
    createdAt: v.number(),
  })
    .index("by_email", ["email"])
    .index("by_verifiedTokenHash", ["verifiedTokenHash"])
    .index("by_expiresAt", ["expiresAt"]),

  orders: defineTable({
    orderCode: v.string(),
    date: v.string(),
    timeFrame: v.optional(
      v.union(v.literal("A"), v.literal("B"), v.literal("C"))
    ),
    timeFrames: v.optional(
      v.array(v.union(v.literal("A"), v.literal("B"), v.literal("C")))
    ),
    arrivalTime: v.optional(v.string()),
    tableCodes: v.array(v.string()),
    addons: v.array(
      v.object({
        id: v.string(),
        qty: v.number(),
        unitPrice: v.number(),
      })
    ),
    guestName: v.string(),
    guestPhone: v.string(),
    guestEmail: v.string(),
    guestNationality: v.optional(v.string()),
    paymentChannel: v.optional(v.string()),
    onepayTxnRef: v.optional(v.string()),
    emailVerifiedAt: v.optional(v.number()),
    termsAcceptedAt: v.optional(v.number()),
    depositPercent: v.union(v.literal(30), v.literal(50), v.literal(100)),
    grossAmount: v.number(),
    discountAmount: v.number(),
    netAmount: v.number(),
    payableAmount: v.number(),
    status: v.union(
      v.literal("PENDING"),
      v.literal("PAID"),
      v.literal("EXPIRED"),
      v.literal("CANCELLED")
    ),
    gatewayTxnRef: v.optional(v.string()),
    holdUntil: v.number(),
    privacyConsentAt: v.optional(v.number()),
    idempotencyKey: v.optional(v.string()),
    orderSecret: v.optional(v.string()),
    paidAmount: v.optional(v.number()),
    paymentIssue: v.optional(v.string()),
    bankVerifiedAt: v.optional(v.number()),
    cancelledAt: v.optional(v.number()),
  })
    .index("by_orderCode", ["orderCode"])
    .index("by_date", ["date"])
    .index("by_status", ["status"])
    .index("by_idempotencyKey", ["idempotencyKey"])
    .index("by_gatewayTxnRef", ["gatewayTxnRef"])
    .index("by_status_phone", ["status", "guestPhone"])
    .index("by_status_email", ["status", "guestEmail"]),

  bookingAuditLogs: defineTable({
    action: v.string(),
    orderCode: v.optional(v.string()),
    tableCode: v.optional(v.string()),
    date: v.optional(v.string()),
    actor: v.string(),
    details: v.optional(v.string()),
    createdAt: v.number(),
  })
    .index("by_createdAt", ["createdAt"])
    .index("by_orderCode", ["orderCode"]),

  siteConfig: defineTable({
    key: v.string(),
    value: v.any(),
    updatedAt: v.number(),
    updatedBy: v.optional(v.string()),
  }).index("by_key", ["key"]),

  adminUsers: defineTable({
    username: v.string(),
    displayName: v.string(),
    role: v.union(v.literal("owner"), v.literal("staff")),
    salt: v.string(),
    passwordHash: v.string(),
    createdAt: v.number(),
    totpEnabled: v.optional(v.boolean()),
    totpSecret: v.optional(v.string()),
    totpPendingSecret: v.optional(v.string()),
    lastUsedTotpStep: v.optional(v.number()),
    recoveryCodeHashes: v.optional(v.array(v.string())),
    disabled: v.optional(v.boolean()),
  }).index("by_username", ["username"]),

  adminSessions: defineTable({
    token: v.string(),
    username: v.string(),
    role: v.union(v.literal("owner"), v.literal("staff")),
    expiresAt: v.number(),
    createdAt: v.number(),
    lastActiveAt: v.optional(v.number()),
  })
    .index("by_token", ["token"])
    .index("by_username", ["username"])
    .index("by_expiresAt", ["expiresAt"]),

  adminMfaChallenges: defineTable({
    challengeTokenHash: v.string(),
    username: v.string(),
    attempts: v.number(),
    expiresAt: v.number(),
    createdAt: v.number(),
  })
    .index("by_challengeHash", ["challengeTokenHash"])
    .index("by_expiresAt", ["expiresAt"]),

  adminLoginAttempts: defineTable({
    username: v.string(),
    failedCount: v.number(),
    windowStart: v.number(),
    lockedUntil: v.optional(v.number()),
  }).index("by_username", ["username"]),
});
