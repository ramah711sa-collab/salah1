import Redis from "ioredis";
import { logger } from "./logger";

const REDIS_URL = process.env.REDIS_URL ?? "redis://localhost:6379";

export const redis = new Redis(REDIS_URL, {
  lazyConnect: true,
  enableReadyCheck: false,
  retryStrategy: (times) => {
    if (times > 5) {
      logger.warn("Redis unavailable after 5 retries — refresh token storage degraded");
      return null;
    }
    return Math.min(times * 200, 2000);
  },
});

redis.on("error", (err: Error) => {
  logger.error({ err }, "Redis connection error");
});

redis.on("connect", () => {
  logger.info("Redis connected");
});

const REFRESH_TOKEN_PREFIX = "refresh:";

export const redisKeys = {
  refreshToken: (tokenId: string) => `${REFRESH_TOKEN_PREFIX}${tokenId}`,
  userSessions: (userId: string) => `user_sessions:${userId}`,
};

export async function setRefreshToken(
  tokenId: string,
  userId: string,
  ttlSeconds: number,
): Promise<void> {
  await redis.setex(redisKeys.refreshToken(tokenId), ttlSeconds, userId);
  await redis.sadd(redisKeys.userSessions(userId), tokenId);
  await redis.expire(redisKeys.userSessions(userId), ttlSeconds);
}

export async function getRefreshToken(tokenId: string): Promise<string | null> {
  return redis.get(redisKeys.refreshToken(tokenId));
}

export async function deleteRefreshToken(tokenId: string, userId: string): Promise<void> {
  await redis.del(redisKeys.refreshToken(tokenId));
  await redis.srem(redisKeys.userSessions(userId), tokenId);
}

export async function deleteAllUserSessions(userId: string): Promise<void> {
  const tokenIds = await redis.smembers(redisKeys.userSessions(userId));
  if (tokenIds.length > 0) {
    const keys = tokenIds.map((id) => redisKeys.refreshToken(id));
    await redis.del(...keys);
  }
  await redis.del(redisKeys.userSessions(userId));
}
