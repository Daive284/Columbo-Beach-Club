import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

export default defineSchema({
  tables: defineTable({
    tableCode: v.string(),
    zone: v.string(),
    minSpend: v.number(),
    capacity: v.number(),
  }).index("by_code", ["tableCode"]),

  tableLocks: defineTable({
    date: v.string(),
    tableCode: v.string(),
    status: v.union(v.literal("holding"), v.literal("reserved")),
    orderCode: v.string(),
    holdUntil: v.optional(v.number()),
  })
    .index("by_date_table", ["date", "tableCode"])
    .index("by_order", ["orderCode"])
    .index("by_status_expiry", ["status", "holdUntil"]),

  orders: defineTable({
    orderCode: v.string(),
    date: v.string(),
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
    depositPercent: v.union(v.literal(30), v.literal(50), v.literal(100)),
    grossAmount: v.number(),
    discountAmount: v.number(),
    netAmount: v.number(),
    payableAmount: v.number(),
    status: v.union(
      v.literal("PENDING"),
      v.literal("PAID"),
      v.literal("EXPIRED")
    ),
    gatewayTxnRef: v.optional(v.string()),
    holdUntil: v.number(),
  }).index("by_orderCode", ["orderCode"]),
});
