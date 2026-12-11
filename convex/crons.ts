import { cronJobs } from "convex/server";
import { internal } from "./_generated/api";

const crons = cronJobs();

crons.interval(
  "cleanup expired table holds",
  { minutes: 2 },
  internal.bookings.cleanupExpiredHolds
);

export default crons;
