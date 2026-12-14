import {
  query,
  mutation,
  internalMutation,
  MutationCtx,
  QueryCtx,
} from "./_generated/server";
import { v, ConvexError } from "convex/values";

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours absolute TTL
const SESSION_IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes inactivity timeout
const MFA_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes for 2FA step
const MAX_MFA_ATTEMPTS = 5;
const HOLD_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_FAILED_LOGINS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes
const PBKDF2_ITERATIONS = 100000;
const DEFAULT_ADMIN_USERNAME = "admin";
const VIETNAM_OFFSET_MS = 7 * 60 * 60 * 1000;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // excludes confusing 0/O/1/I

const ALLOWED_CONFIG_KEYS = new Set([
  "tables",
  "zones",
  "promos",
  "promoPins",
  "tickets",
  "fbAddons",
  "settings",
]);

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

function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashSessionToken(rawToken: string): Promise<string> {
  const hex = await sha256Hex(`${rawToken}:columbo-session-v2`);
  return `sha256:${hex}`;
}

async function hashRecoveryCode(salt: string, code: string): Promise<string> {
  const normalized = code.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  return await sha256Hex(`${salt}:${normalized}:columbo-recovery-v1`);
}

function generateRecoveryCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const bytes = new Uint8Array(8);
    crypto.getRandomValues(bytes);
    let raw = "";
    for (let j = 0; j < 8; j++) {
      raw += RECOVERY_ALPHABET[bytes[j] % RECOVERY_ALPHABET.length];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
  }
  return codes;
}

// ============================================================================
// RFC 6238 TOTP (PURE WEB CRYPTO HMAC-SHA1)
// ============================================================================

function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str: string): Uint8Array {
  const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function generateBase32Secret(): string {
  const bytes = new Uint8Array(20); // 160-bit RFC 4226/6238 secret
  crypto.getRandomValues(bytes);
  return base32Encode(bytes);
}

async function computeTotpAtStep(
  secretBase32: string,
  step: number
): Promise<string> {
  const keyBytes = base32Decode(secretBase32);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(step / 0x100000000);
  const low = step >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", cryptoKey, counterBuf)
  );
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, "0");
}

async function verifyTotpCode(
  secretBase32: string,
  rawCode: string,
  lastUsedStep: number | undefined,
  nowMs: number
): Promise<{ valid: boolean; step: number }> {
  const code = rawCode.trim().replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) return { valid: false, step: -1 };

  const currentStep = Math.floor(nowMs / 30000);
  const minAllowedStep = (lastUsedStep ?? -1) + 1;
  // Allow ±1 step (±30s clock skew), strictly enforcing single-use step progression
  for (const step of [currentStep - 1, currentStep, currentStep + 1]) {
    if (step < minAllowedStep) continue;
    const expected = await computeTotpAtStep(secretBase32, step);
    if (constantTimeEqual(code, expected)) {
      return { valid: true, step };
    }
  }
  return { valid: false, step: -1 };
}

// ============================================================================
// PASSWORD HASHING & AUTH HELPERS
// ============================================================================

async function hashPasswordLegacyV1(
  salt: string,
  password: string
): Promise<string> {
  return await sha256Hex(`${salt}:${password}:columbo-admin-v1`);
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
  now: number,
  forceLockout = false
) {
  const existing = await ctx.db
    .query("adminLoginAttempts")
    .withIndex("by_username", (q) => q.eq("username", normalizedUser))
    .unique();

  if (!existing) {
    await ctx.db.insert("adminLoginAttempts", {
      username: normalizedUser,
      failedCount: forceLockout ? MAX_FAILED_LOGINS : 1,
      windowStart: now,
      lockedUntil: forceLockout ? now + LOCKOUT_DURATION_MS : undefined,
    });
    return;
  }

  const windowExpired = now - existing.windowStart > LOGIN_WINDOW_MS;
  const nextCount = forceLockout
    ? MAX_FAILED_LOGINS
    : windowExpired
      ? 1
      : existing.failedCount + 1;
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

async function findSessionByRawToken(
  ctx: QueryCtx | MutationCtx,
  rawToken: string
) {
  const trimmed = (rawToken || "").trim();
  if (!trimmed) return null;
  const hashed = await hashSessionToken(trimmed);
  return await ctx.db
    .query("adminSessions")
    .withIndex("by_token", (q) => q.eq("token", hashed))
    .unique();
}

async function createHashedAdminSession(
  ctx: MutationCtx,
  user: { username: string; role: "owner" | "staff" },
  now: number
) {
  const rawToken = randomHex(32);
  const hashedToken = await hashSessionToken(rawToken);
  const expiresAt = now + SESSION_TTL_MS;
  await ctx.db.insert("adminSessions", {
    token: hashedToken,
    username: user.username,
    role: user.role,
    expiresAt,
    createdAt: now,
    lastActiveAt: now,
  });
  return { rawToken, expiresAt };
}

async function requireAdminSession(
  ctx: QueryCtx | MutationCtx,
  token: string
) {
  const now = Date.now();
  const session = await findSessionByRawToken(ctx, token);
  if (!session || session.expiresAt <= now) {
    throw new ConvexError("SESSION_EXPIRED");
  }
  const lastActive = session.lastActiveAt ?? session.createdAt;
  if (now - lastActive > SESSION_IDLE_TIMEOUT_MS) {
    throw new ConvexError("SESSION_IDLE_EXPIRED");
  }
  const user = await ctx.db
    .query("adminUsers")
    .withIndex("by_username", (q) => q.eq("username", session.username))
    .unique();
  if (!user || user.disabled) {
    throw new ConvexError("ACCOUNT_DISABLED");
  }
  return session;
}

async function requireOwnerSession(
  ctx: QueryCtx | MutationCtx,
  token: string
) {
  const session = await requireAdminSession(ctx, token);
  if (session.role !== "owner") {
    throw new ConvexError("FORBIDDEN_OWNER_ONLY");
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
      ? (zonesValue as Record<
          string,
          { minSpend?: number; depositPrice?: number }
        >)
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
      depositPrice?: number;
      capacity?: number;
    };
    const code = typeof tb.id === "string" ? tb.id.trim().toUpperCase() : "";
    if (!code) continue;
    incomingCodes.add(code);
  }

  if (incomingCodes.size === 0 && existingRows.length > 0) {
    throw new ConvexError("EMPTY_TABLES_CONFIG");
  }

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
        lk.status === "holding" &&
        typeof lk.holdUntil === "number" &&
        lk.holdUntil > 0 &&
        lk.holdUntil <= now;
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
      depositPrice?: number;
      capacity?: number;
    };
    const code = typeof tb.id === "string" ? tb.id.trim().toUpperCase() : "";
    if (!code) continue;

    const zoneId = typeof tb.zone === "string" ? tb.zone : "vip";
    const zoneRawMinSpend = zonesObj[zoneId]?.minSpend;
    const zoneDefaultMinSpend =
      zoneRawMinSpend != null &&
      !Number.isNaN(Number(zoneRawMinSpend)) &&
      Number(zoneRawMinSpend) > 0
        ? Math.round(Number(zoneRawMinSpend))
        : 0;
    const effectiveMinSpend =
      tb.minSpend != null && !Number.isNaN(Number(tb.minSpend))
        ? Math.max(0, Math.round(Number(tb.minSpend)))
        : zoneDefaultMinSpend;

    const zoneRawDeposit = zonesObj[zoneId]?.depositPrice;
    const effectiveDepositPrice =
      tb.depositPrice != null && !Number.isNaN(Number(tb.depositPrice))
        ? Math.max(0, Math.round(Number(tb.depositPrice)))
        : zoneRawDeposit != null && !Number.isNaN(Number(zoneRawDeposit))
          ? Math.max(0, Math.round(Number(zoneRawDeposit)))
          : undefined;

    const capacity = Math.max(1, Number(tb.capacity) || 4);

    const existing = existingByCode.get(code);
    if (existing) {
      if (
        existing.zone !== zoneId ||
        existing.minSpend !== effectiveMinSpend ||
        existing.depositPrice !== effectiveDepositPrice ||
        existing.capacity !== capacity
      ) {
        await ctx.db.patch(existing._id, {
          zone: zoneId,
          minSpend: effectiveMinSpend,
          depositPrice: effectiveDepositPrice,
          capacity,
        });
      }
    } else {
      await ctx.db.insert("tables", {
        tableCode: code,
        zone: zoneId,
        minSpend: effectiveMinSpend,
        depositPrice: effectiveDepositPrice,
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
      turnstileRequired: false, // Temporarily disabled per user request
      sections,
    };
  },
});

// ============================================================================
// ADMIN AUTHENTICATION (PBKDF2 + TWO-STAGE 2FA TOTP + HASHED SESSIONS)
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

    if (!user || user.disabled) {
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

    // Transparently upgrade legacy SHA-256 hashes to PBKDF2-SHA256 (100k rounds)
    if (verification.needsUpgrade) {
      const freshSalt = randomHex(16);
      const upgradedHash = await hashPasswordPbkdf2(freshSalt, password);
      await ctx.db.patch(user._id, {
        salt: freshSalt,
        passwordHash: upgradedHash,
      });
    }

    // Stage 1 -> Stage 2 MFA Gate: NEVER issue an adminSession before 2FA passes!
    if (user.totpEnabled && user.totpSecret) {
      const rawChallenge = randomHex(32);
      const challengeTokenHash = await sha256Hex(
        `${rawChallenge}:columbo-mfa-v1`
      );
      const challengeExpiresAt = now + MFA_CHALLENGE_TTL_MS;
      await ctx.db.insert("adminMfaChallenges", {
        challengeTokenHash,
        username: user.username,
        attempts: 0,
        expiresAt: challengeExpiresAt,
        createdAt: now,
      });
      return {
        mfaRequired: true as const,
        challengeToken: rawChallenge,
        username: user.username,
        displayName: user.displayName,
        expiresAt: challengeExpiresAt,
      };
    }

    await clearLoginAttempts(ctx, normalizedUser);
    const { rawToken, expiresAt } = await createHashedAdminSession(
      ctx,
      user,
      now
    );

    await writeAdminAudit(ctx, {
      action: "ADMIN_LOGIN",
      actor: `admin:${user.username}`,
      details: `role=${user.role}; 2fa=off`,
    });

    return {
      mfaRequired: false as const,
      token: rawToken,
      username: user.username,
      displayName: user.displayName,
      role: user.role,
      expiresAt,
      totpEnabled: false,
    };
  },
});

export const verifyMfaLogin = mutation({
  args: {
    challengeToken: v.string(),
    code: v.string(),
  },
  handler: async (ctx, { challengeToken, code }) => {
    const now = Date.now();
    const trimmedChallenge = challengeToken.trim();
    if (!trimmedChallenge) throw new ConvexError("MFA_CHALLENGE_INVALID");

    const challengeHash = await sha256Hex(
      `${trimmedChallenge}:columbo-mfa-v1`
    );
    const challenge = await ctx.db
      .query("adminMfaChallenges")
      .withIndex("by_challengeHash", (q) =>
        q.eq("challengeTokenHash", challengeHash)
      )
      .unique();

    if (!challenge || challenge.expiresAt <= now) {
      if (challenge) await ctx.db.delete(challenge._id);
      throw new ConvexError("MFA_CHALLENGE_EXPIRED");
    }

    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", challenge.username))
      .unique();
    if (!user || user.disabled || !user.totpEnabled || !user.totpSecret) {
      await ctx.db.delete(challenge._id);
      throw new ConvexError("MFA_CHALLENGE_INVALID");
    }

    const attemptLock = await ctx.db
      .query("adminLoginAttempts")
      .withIndex("by_username", (q) => q.eq("username", user.username))
      .unique();
    if (attemptLock && attemptLock.lockedUntil && attemptLock.lockedUntil > now) {
      await ctx.db.delete(challenge._id);
      throw new ConvexError("TOO_MANY_ATTEMPTS");
    }

    const cleanCode = code.trim();
    let verified = false;
    let usedRecoveryCode = false;

    // 1. Try 6-digit TOTP with anti-replay step tracking
    if (/^\d{6}$/.test(cleanCode.replace(/\s+/g, ""))) {
      const res = await verifyTotpCode(
        user.totpSecret,
        cleanCode,
        user.lastUsedTotpStep,
        now
      );
      if (res.valid) {
        verified = true;
        await ctx.db.patch(user._id, { lastUsedTotpStep: res.step });
      }
    } else if (
      Array.isArray(user.recoveryCodeHashes) &&
      user.recoveryCodeHashes.length > 0
    ) {
      // 2. Try single-use 8-char recovery code
      const candidateHash = await hashRecoveryCode(user.salt, cleanCode);
      const matchIdx = user.recoveryCodeHashes.findIndex((h) =>
        constantTimeEqual(h, candidateHash)
      );
      if (matchIdx >= 0) {
        verified = true;
        usedRecoveryCode = true;
        const remaining = user.recoveryCodeHashes.filter(
          (_, idx) => idx !== matchIdx
        );
        await ctx.db.patch(user._id, { recoveryCodeHashes: remaining });
      }
    }

    if (!verified) {
      const nextAttempts = challenge.attempts + 1;
      if (nextAttempts >= MAX_MFA_ATTEMPTS) {
        await ctx.db.delete(challenge._id);
        await recordFailedLoginAttempt(ctx, user.username, now, true);
        await writeAdminAudit(ctx, {
          action: "ADMIN_2FA_LOCKOUT",
          actor: `admin:${user.username}`,
          details: "Exceeded 5 invalid 2FA attempts",
        });
        throw new ConvexError("TOO_MANY_ATTEMPTS");
      }
      await ctx.db.patch(challenge._id, { attempts: nextAttempts });
      throw new ConvexError("INVALID_MFA_CODE");
    }

    // Consume challenge immediately (single-use)
    await ctx.db.delete(challenge._id);
    await clearLoginAttempts(ctx, user.username);

    const { rawToken, expiresAt } = await createHashedAdminSession(
      ctx,
      user,
      now
    );

    await writeAdminAudit(ctx, {
      action: usedRecoveryCode ? "ADMIN_LOGIN_RECOVERY_CODE" : "ADMIN_LOGIN_2FA",
      actor: `admin:${user.username}`,
      details: `role=${user.role}`,
    });

    return {
      mfaRequired: false as const,
      token: rawToken,
      username: user.username,
      displayName: user.displayName,
      role: user.role,
      expiresAt,
      totpEnabled: true,
      usedRecoveryCode,
    };
  },
});

export const verifySession = query({
  args: { token: v.string() },
  handler: async (ctx, { token }) => {
    const now = Date.now();
    const session = await findSessionByRawToken(ctx, token);
    if (!session || session.expiresAt <= now) {
      return { valid: false };
    }
    const lastActive = session.lastActiveAt ?? session.createdAt;
    if (now - lastActive > SESSION_IDLE_TIMEOUT_MS) {
      return { valid: false, reason: "IDLE_TIMEOUT" };
    }
    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", session.username))
      .unique();
    if (!user || user.disabled) {
      return { valid: false };
    }
    return {
      valid: true,
      username: session.username,
      displayName: user.displayName || session.username,
      role: session.role,
      expiresAt: session.expiresAt,
      totpEnabled: Boolean(user.totpEnabled),
      recoveryCodesLeft: Array.isArray(user.recoveryCodeHashes)
        ? user.recoveryCodeHashes.length
        : 0,
    };
  },
});

export const touchSession = mutation({
  args: { token: v.string() },
  handler: async (ctx, { token }) => {
    const session = await requireAdminSession(ctx, token);
    await ctx.db.patch(session._id, { lastActiveAt: Date.now() });
    return { ok: true };
  },
});

export const logout = mutation({
  args: { token: v.string() },
  handler: async (ctx, { token }) => {
    const session = await findSessionByRawToken(ctx, token);
    if (session) {
      await ctx.db.delete(session._id);
      await writeAdminAudit(ctx, {
        action: "ADMIN_LOGOUT",
        actor: `admin:${session.username}`,
      });
    }
    return { ok: true };
  },
});

export const beginTotpSetup = mutation({
  args: { token: v.string() },
  handler: async (ctx, { token }) => {
    const session = await requireAdminSession(ctx, token);
    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", session.username))
      .unique();
    if (!user) throw new ConvexError("UNAUTHORIZED");
    if (user.totpEnabled) throw new ConvexError("TOTP_ALREADY_ENABLED");

    const secret = generateBase32Secret();
    await ctx.db.patch(user._id, { totpPendingSecret: secret });

    const issuer = "Columbo Beach Club";
    const label = encodeURIComponent(`${issuer}:${user.username}`);
    const otpauthUri = `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

    return { secret, otpauthUri };
  },
});

export const confirmTotpSetup = mutation({
  args: {
    token: v.string(),
    code: v.string(),
  },
  handler: async (ctx, { token, code }) => {
    const now = Date.now();
    const session = await requireAdminSession(ctx, token);
    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", session.username))
      .unique();
    if (!user || !user.totpPendingSecret) {
      throw new ConvexError("TOTP_SETUP_NOT_STARTED");
    }

    const check = await verifyTotpCode(user.totpPendingSecret, code, -1, now);
    if (!check.valid) {
      throw new ConvexError("INVALID_MFA_CODE");
    }

    const recoveryCodes = generateRecoveryCodes(8);
    const recoveryCodeHashes = await Promise.all(
      recoveryCodes.map((c) => hashRecoveryCode(user.salt, c))
    );

    await ctx.db.patch(user._id, {
      totpEnabled: true,
      totpSecret: user.totpPendingSecret,
      totpPendingSecret: undefined,
      lastUsedTotpStep: check.step,
      recoveryCodeHashes,
    });

    await writeAdminAudit(ctx, {
      action: "ADMIN_2FA_ENABLED",
      actor: `admin:${user.username}`,
      details: "Enabled TOTP 2FA with 8 recovery codes",
    });

    return { ok: true, recoveryCodes };
  },
});

export const disableTotp = mutation({
  args: {
    token: v.string(),
    currentPassword: v.string(),
    code: v.string(),
  },
  handler: async (ctx, { token, currentPassword, code }) => {
    const now = Date.now();
    const session = await requireAdminSession(ctx, token);
    const user = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", session.username))
      .unique();
    if (!user || !user.totpEnabled || !user.totpSecret) {
      throw new ConvexError("TOTP_NOT_ENABLED");
    }

    // Step-up verification: require BOTH password and current 2FA code
    const pwdCheck = await verifyPassword(
      user.salt,
      currentPassword,
      user.passwordHash
    );
    if (!pwdCheck.valid) throw new ConvexError("WRONG_CURRENT_PASSWORD");

    const cleanCode = code.trim();
    let mfaOk = false;
    const totpCheck = await verifyTotpCode(
      user.totpSecret,
      cleanCode,
      user.lastUsedTotpStep,
      now
    );
    if (totpCheck.valid) {
      mfaOk = true;
    } else if (Array.isArray(user.recoveryCodeHashes)) {
      const candidateHash = await hashRecoveryCode(user.salt, cleanCode);
      if (
        user.recoveryCodeHashes.some((h) => constantTimeEqual(h, candidateHash))
      ) {
        mfaOk = true;
      }
    }
    if (!mfaOk) throw new ConvexError("INVALID_MFA_CODE");

    await ctx.db.patch(user._id, {
      totpEnabled: false,
      totpSecret: undefined,
      totpPendingSecret: undefined,
      recoveryCodeHashes: undefined,
      lastUsedTotpStep: undefined,
    });

    await writeAdminAudit(ctx, {
      action: "ADMIN_2FA_DISABLED",
      actor: `admin:${user.username}`,
    });

    return { ok: true };
  },
});

export const changePassword = mutation({
  args: {
    token: v.string(),
    currentPassword: v.string(),
    newPassword: v.string(),
    totpCode: v.optional(v.string()),
  },
  handler: async (ctx, { token, currentPassword, newPassword, totpCode }) => {
    const now = Date.now();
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

    // Step-up 2FA required when changing password if 2FA is active
    let nextTotpStep = user.lastUsedTotpStep;
    if (user.totpEnabled && user.totpSecret) {
      const mfaCheck = await verifyTotpCode(
        user.totpSecret,
        totpCode || "",
        user.lastUsedTotpStep,
        now
      );
      if (!mfaCheck.valid) {
        throw new ConvexError("INVALID_MFA_CODE");
      }
      nextTotpStep = mfaCheck.step;
    }

    const newSalt = randomHex(16);
    const newHash = await hashPasswordPbkdf2(newSalt, newPassword);
    // Re-hash recovery codes if salt changes? Keep recovery hashes valid by only rotating password salt or regenerating?
    // Wait: recoveryCodeHashes used user.salt! If 2FA is active and we rotate user.salt, re-issue fresh recovery codes OR keep recovery salt separate!
    // Best practice: preserve existing recoveryCodeHashes by keeping user.salt unchanged when 2FA has recovery codes, OR use a separate salt prefix inside passwordHash.
    // Let's keep existing recovery codes 100% valid by only changing salt if no recoveryCodeHashes exist!
    const effectiveSalt =
      Array.isArray(user.recoveryCodeHashes) &&
      user.recoveryCodeHashes.length > 0
        ? user.salt
        : newSalt;
    const effectiveHash =
      effectiveSalt === newSalt
        ? newHash
        : await hashPasswordPbkdf2(effectiveSalt, newPassword);

    await ctx.db.patch(user._id, {
      salt: effectiveSalt,
      passwordHash: effectiveHash,
      lastUsedTotpStep: nextTotpStep,
    });

    // Revoke ALL existing admin sessions for this account and issue a fresh hashed token
    const existingSessions = await ctx.db
      .query("adminSessions")
      .withIndex("by_username", (q) => q.eq("username", user.username))
      .collect();
    for (const s of existingSessions) {
      await ctx.db.delete(s._id);
    }

    const { rawToken, expiresAt } = await createHashedAdminSession(
      ctx,
      user,
      now
    );

    await writeAdminAudit(ctx, {
      action: "ADMIN_PASSWORD_CHANGED",
      actor: `admin:${user.username}`,
      details: `revokedSessions=${existingSessions.length}`,
    });

    return { ok: true, token: rawToken, expiresAt };
  },
});

// ============================================================================
// OWNER-ONLY STAFF ACCOUNT MANAGEMENT (RBAC)
// ============================================================================

export const createStaffUser = mutation({
  args: {
    token: v.string(),
    username: v.string(),
    displayName: v.string(),
    password: v.string(),
  },
  handler: async (ctx, { token, username, displayName, password }) => {
    const owner = await requireOwnerSession(ctx, token);
    const normUser = username.trim().toLowerCase();
    const cleanName = displayName.trim();
    if (!/^[a-z0-9._-]{3,32}$/.test(normUser)) {
      throw new ConvexError("INVALID_USERNAME");
    }
    if (cleanName.length < 2 || cleanName.length > 80) {
      throw new ConvexError("INVALID_DISPLAY_NAME");
    }
    if (password.trim().length < 8) {
      throw new ConvexError("PASSWORD_TOO_SHORT");
    }

    const exists = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", normUser))
      .unique();
    if (exists) throw new ConvexError("USERNAME_EXISTS");

    const salt = randomHex(16);
    const passwordHash = await hashPasswordPbkdf2(salt, password);
    await ctx.db.insert("adminUsers", {
      username: normUser,
      displayName: cleanName,
      role: "staff",
      salt,
      passwordHash,
      createdAt: Date.now(),
      disabled: false,
    });

    await writeAdminAudit(ctx, {
      action: "OWNER_CREATED_STAFF",
      actor: `admin:${owner.username}`,
      details: `staff=${normUser} (${cleanName})`,
    });

    return { ok: true, username: normUser };
  },
});

export const toggleStaffDisabled = mutation({
  args: {
    token: v.string(),
    username: v.string(),
    disabled: v.boolean(),
  },
  handler: async (ctx, { token, username, disabled }) => {
    const owner = await requireOwnerSession(ctx, token);
    const normUser = username.trim().toLowerCase();
    const target = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", normUser))
      .unique();
    if (!target || target.role !== "staff") {
      throw new ConvexError("STAFF_NOT_FOUND");
    }

    await ctx.db.patch(target._id, { disabled });
    if (disabled) {
      const sessions = await ctx.db
        .query("adminSessions")
        .withIndex("by_username", (q) => q.eq("username", normUser))
        .collect();
      for (const s of sessions) await ctx.db.delete(s._id);
    }

    await writeAdminAudit(ctx, {
      action: disabled ? "OWNER_DISABLED_STAFF" : "OWNER_ENABLED_STAFF",
      actor: `admin:${owner.username}`,
      details: `staff=${normUser}`,
    });

    return { ok: true };
  },
});

export const deleteStaffUser = mutation({
  args: {
    token: v.string(),
    username: v.string(),
  },
  handler: async (ctx, { token, username }) => {
    const owner = await requireOwnerSession(ctx, token);
    const normUser = username.trim().toLowerCase();
    const target = await ctx.db
      .query("adminUsers")
      .withIndex("by_username", (q) => q.eq("username", normUser))
      .unique();
    if (!target || target.role !== "staff") {
      throw new ConvexError("STAFF_NOT_FOUND");
    }

    const sessions = await ctx.db
      .query("adminSessions")
      .withIndex("by_username", (q) => q.eq("username", normUser))
      .collect();
    for (const s of sessions) await ctx.db.delete(s._id);
    await ctx.db.delete(target._id);

    await writeAdminAudit(ctx, {
      action: "OWNER_DELETED_STAFF",
      actor: `admin:${owner.username}`,
      details: `staff=${normUser}`,
    });

    return { ok: true };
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

    const expiredChallenges = await ctx.db
      .query("adminMfaChallenges")
      .withIndex("by_expiresAt", (q) => q.lte("expiresAt", now))
      .collect();
    for (const c of expiredChallenges) {
      await ctx.db.delete(c._id);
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
      cleanedChallenges: expiredChallenges.length,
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
    timeFrame: v.optional(
      v.union(v.literal("A"), v.literal("B"), v.literal("C"))
    ),
  },
  handler: async (ctx, { token, date, timeFrame }) => {
    const session = await requireAdminSession(ctx, token);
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

    const isOwner = session.role === "owner";

    const [
      configRows,
      scopedLocks,
      scopedOrders,
      recentAuditLogs,
      currentUser,
      allAdminUsers,
    ] = await Promise.all([
      ctx.db.query("siteConfig").collect(),
      ctx.db
        .query("tableLocks")
        .withIndex("by_date", (q) => q.gte("date", lockFloor))
        .collect(),
      ctx.db
        .query("orders")
        .withIndex("by_date", (q) => q.gte("date", orderFloorDate))
        .collect(),
      isOwner
        ? ctx.db
            .query("bookingAuditLogs")
            .withIndex("by_createdAt")
            .order("desc")
            .take(40)
        : Promise.resolve([]),
      ctx.db
        .query("adminUsers")
        .withIndex("by_username", (q) => q.eq("username", session.username))
        .unique(),
      isOwner ? ctx.db.query("adminUsers").collect() : Promise.resolve([]),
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
    const dateStatusesByFrame: Record<
      "A" | "B" | "C",
      Record<string, "holding" | "reserved">
    > = { A: {}, B: {}, C: {} };

    for (const lk of scopedLocks) {
      const isExpiredHold =
        lk.status === "holding" &&
        typeof lk.holdUntil === "number" &&
        lk.holdUntil > 0 &&
        lk.holdUntil <= now;
      if (isExpiredHold) continue;
      if (!statusesByDate[lk.date]) statusesByDate[lk.date] = {};
      if (statusesByDate[lk.date][lk.tableCode] !== "reserved") {
        statusesByDate[lk.date][lk.tableCode] = lk.status;
      }
      if (lk.date === date) {
        const frames: Array<"A" | "B" | "C"> = lk.timeFrame
          ? [lk.timeFrame]
          : ["A", "B", "C"];
        for (const f of frames) {
          if (dateStatusesByFrame[f][lk.tableCode] !== "reserved") {
            dateStatusesByFrame[f][lk.tableCode] = lk.status;
          }
        }
      }
    }

    const activeFrame = timeFrame || "B";

    const sortedOrders = scopedOrders
      .sort((a, b) => b._creationTime - a._creationTime)
      .map((o) => ({
        orderCode: o.orderCode,
        date: o.date,
        timeFrame: o.timeFrame,
        timeFrames: o.timeFrames,
        arrivalTime: o.arrivalTime,
        tableCodes: o.tableCodes,
        addons: o.addons,
        guestName: o.guestName,
        guestPhone: o.guestPhone,
        guestEmail: o.guestEmail,
        guestNationality: o.guestNationality,
        paymentChannel: o.paymentChannel,
        emailVerifiedAt: o.emailVerifiedAt,
        depositPercent: o.depositPercent,
        grossAmount: o.grossAmount,
        discountAmount: o.discountAmount,
        netAmount: o.netAmount,
        payableAmount: o.payableAmount,
        paidAmount: o.paidAmount,
        paymentIssue: o.paymentIssue,
        bankVerifiedAt: o.bankVerifiedAt,
        status: o.status,
        gatewayTxnRef: o.gatewayTxnRef,
        holdUntil: o.holdUntil,
        cancelledAt: o.cancelledAt,
        createdAt: o._creationTime,
      }));

    const staffUsers = isOwner
      ? allAdminUsers
          .filter((u) => u.role === "staff")
          .map((u) => ({
            username: u.username,
            displayName: u.displayName,
            role: u.role,
            disabled: Boolean(u.disabled),
            totpEnabled: Boolean(u.totpEnabled),
            createdAt: u.createdAt,
          }))
      : [];

    return {
      date,
      timeFrame: activeFrame,
      dateStatuses: dateStatusesByFrame[activeFrame] || {},
      dateStatusesByFrame,
      statusesByDate,
      orders: sortedOrders,
      auditLogs: recentAuditLogs,
      staffUsers,
      securityStatus: {
        role: session.role,
        totpEnabled: Boolean(currentUser?.totpEnabled),
        recoveryCodesLeft: Array.isArray(currentUser?.recoveryCodeHashes)
          ? currentUser.recoveryCodeHashes.length
          : 0,
        turnstileSecretConfigured: Boolean(
          (process.env.TURNSTILE_SECRET || "").trim()
        ),
        paymentWebhookConfigured: Boolean(
          (
            process.env.PAYMENT_WEBHOOK_SECRET ||
            process.env.SEPAY_WEBHOOK_API_KEY ||
            ""
          ).trim()
        ),
        bankCheckApiConfigured: Boolean(
          (process.env.BANK_CHECK_API_URL || "").trim() &&
            (process.env.BANK_CHECK_API_KEY || "").trim()
        ),
      },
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
    const session = await requireOwnerSession(ctx, token);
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
    const session = await requireOwnerSession(ctx, token);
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

    await writeAdminAudit(ctx, {
      action: "OWNER_SAVED_CONFIG",
      actor: `admin:${session.username}`,
      details: `section=${key}`,
    });

    return { ok: true, key, updatedAt: now };
  },
});

export const setTableStatusAdmin = mutation({
  args: {
    token: v.string(),
    date: v.string(),
    tableCode: v.string(),
    timeFrame: v.optional(
      v.union(v.literal("A"), v.literal("B"), v.literal("C"))
    ),
    status: v.union(
      v.literal("available"),
      v.literal("holding"),
      v.literal("reserved")
    ),
  },
  handler: async (ctx, { token, date, tableCode, timeFrame, status }) => {
    const session = await requireAdminSession(ctx, token);
    await ctx.db.patch(session._id, { lastActiveAt: Date.now() });
    const dateStr = date.trim();
    const code = tableCode.trim().toUpperCase();
    const frame = timeFrame || "B";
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

    const allDateLocks = await ctx.db
      .query("tableLocks")
      .withIndex("by_date_table", (q) =>
        q.eq("date", dateStr).eq("tableCode", code)
      )
      .collect();
    const existingLocks = allDateLocks.filter(
      (lk) => !lk.timeFrame || lk.timeFrame === frame
    );
    const existing = existingLocks[0];

    const now = Date.now();
    if (status === "available") {
      for (const lk of existingLocks) await ctx.db.delete(lk._id);
      if (existing?.orderCode) {
        const linkedOrder = await ctx.db
          .query("orders")
          .withIndex("by_orderCode", (q) => q.eq("orderCode", existing.orderCode))
          .unique();
        if (linkedOrder && linkedOrder.status === "PENDING") {
          const remainingLocks = await ctx.db
            .query("tableLocks")
            .withIndex("by_order", (q) => q.eq("orderCode", existing.orderCode))
            .collect();
          if (remainingLocks.length === 0) {
            await ctx.db.patch(linkedOrder._id, {
              status: "CANCELLED",
              cancelledAt: now,
            });
          }
        }
      }
      await writeAdminAudit(ctx, {
        action: "ADMIN_TABLE_STATUS_CHANGED",
        tableCode: code,
        date: dateStr,
        orderCode: existing?.orderCode,
        actor: `admin:${session.username}`,
        details: `frame=${frame}; from=${existing?.status || "available"}; to=available`,
      });
      return { date: dateStr, tableCode: code, timeFrame: frame, status: "available" };
    }

    const holdUntil = status === "holding" ? now + HOLD_TTL_MS : undefined;

    if (existing) {
      for (const dup of existingLocks.slice(1)) await ctx.db.delete(dup._id);
      await ctx.db.patch(existing._id, {
        status,
        timeFrame: existing.timeFrame || frame,
        holdUntil,
      });

      if (status === "reserved" && existing.orderCode) {
        const linkedOrder = await ctx.db
          .query("orders")
          .withIndex("by_orderCode", (q) => q.eq("orderCode", existing.orderCode))
          .unique();
        if (linkedOrder && linkedOrder.status !== "PAID") {
          const orderLocks = await ctx.db
            .query("tableLocks")
            .withIndex("by_order", (q) => q.eq("orderCode", existing.orderCode))
            .collect();
          const allReserved = linkedOrder.tableCodes.every((tCode) =>
            orderLocks.some(
              (lk) => lk.tableCode === tCode && lk.status === "reserved"
            )
          );
          if (allReserved) {
            await ctx.db.patch(linkedOrder._id, {
              status: "PAID",
              paidAmount: linkedOrder.paidAmount ?? linkedOrder.payableAmount,
              paymentIssue: undefined,
              gatewayTxnRef:
                linkedOrder.gatewayTxnRef ||
                `ADMIN-MAP-${session.username}-${now}`,
            });
            await writeAdminAudit(ctx, {
              action: "ADMIN_MAP_CONFIRMED_ORDER",
              orderCode: linkedOrder.orderCode,
              tableCode: code,
              date: dateStr,
              actor: `admin:${session.username}`,
              details: `frame=${frame}; syncedOrderPaid=true; tables=${linkedOrder.tableCodes.join(",")}`,
            });
          }
        }
      }
    } else {
      await ctx.db.insert("tableLocks", {
        date: dateStr,
        tableCode: code,
        timeFrame: frame,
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
      details: `frame=${frame}; from=${existing?.status || "available"}; to=${status}`,
    });

    return { date: dateStr, tableCode: code, timeFrame: frame, status };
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
    await ctx.db.patch(session._id, { lastActiveAt: now });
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

    const orderFrames: Array<"A" | "B" | "C" | undefined> =
      Array.isArray(order.timeFrames) && order.timeFrames.length > 0
        ? order.timeFrames
        : [order.timeFrame];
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
          const overlapsFrame = orderFrames.some(
            (f) => !existing.timeFrame || !f || existing.timeFrame === f
          );
          if (!overlapsFrame) continue;
          const isExpiredHold =
            existing.status === "holding" &&
            typeof existing.holdUntil === "number" &&
            existing.holdUntil > 0 &&
            existing.holdUntil <= now;
          if (isExpiredHold) {
            expiredLocksToDelete.push(existing._id);
          } else {
            throw new ConvexError(
              `TABLE_CONFLICT_ANOTHER_ORDER:${code}:${existing.orderCode}`
            );
          }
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

    for (const lk of locks) {
      await ctx.db.patch(lk._id, {
        status: "reserved",
        holdUntil: undefined,
      });
    }
    for (const code of order.tableCodes) {
      for (const f of orderFrames) {
        const hasLock = locks.some(
          (l) => l.tableCode === code && (!l.timeFrame || !f || l.timeFrame === f)
        );
        if (!hasLock) {
          await ctx.db.insert("tableLocks", {
            date: order.date,
            tableCode: code,
            timeFrame: f,
            status: "reserved",
            orderCode,
            holdUntil: undefined,
          });
        }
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
