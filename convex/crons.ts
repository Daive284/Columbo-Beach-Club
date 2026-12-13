import { cronJobs } from "convex/server";
import { internal } from "./_generated/api";

const crons = cronJobs();

crons.interval(
  "cleanup expired table holds",
  { minutes: 2 },
  internal.bookings.cleanupExpiredHolds
);

crons.interval(
  "poll bank transfers for auto-confirm",
  { minutes: 1 },
  internal.bookings.pollPendingBankTransfers
);

crons.interval(
  "cleanup expired admin sessions",
  { hours: 6 },
  internal.admin.cleanupExpiredSessions
);

crons.interval(
  "cleanup old table locks",
  { hours: 24 },
  internal.bookings.cleanupOldTableLocks
);

export default crons;
