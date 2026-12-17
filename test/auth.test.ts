import type { Request, Response } from "express";
import { describe, expect, it, vi } from "vitest";

import { bearerToken } from "../src/auth";
import { UnauthorizedError } from "../src/errors";
import { getSessionUser } from "../src/session";

describe("session provider compatibility", () => {
  const request = (provider: string) =>
    ({
      session: {
        userId: "1",
        provider,
        providerUserId: "subject",
        email: "user@example.com",
      },
    }) as unknown as Request;

  it("requires old PocketBase sessions to sign in again", () => {
    expect(() => getSessionUser(request("pocketbase"))).toThrow(UnauthorizedError);
  });
  it.each(["google", "oidc:https://id.example.com"])(
    "requires legacy %s profile cookies to sign in again",
    provider => {
      expect(() => getSessionUser(request(provider))).toThrow(UnauthorizedError);
    },
  );
});

describe("bearerToken", () => {
  const guard = bearerToken("release-sync-secret");
  const res = {} as Response;

  function request(authorization?: string): Request {
    return { headers: { authorization } } as unknown as Request;
  }

  it.each([
    "Bearer release-sync-secret",
    "bearer release-sync-secret",
    "BEARER  release-sync-secret",
  ])("calls next for %j", authorization => {
    const next = vi.fn();
    guard(request(authorization), res, next);
    expect(next).toHaveBeenCalledOnce();
  });

  it.each([
    ["no header", undefined],
    ["wrong token", "Bearer nope"],
    ["missing scheme", "release-sync-secret"],
    ["prefix of the token", "Bearer release-sync"],
    ["token in a different case", "Bearer RELEASE-SYNC-SECRET"],
  ])("rejects %s without calling next", (_label, authorization) => {
    const next = vi.fn();
    expect(() => guard(request(authorization), res, next)).toThrow(UnauthorizedError);
    expect(next).not.toHaveBeenCalled();
  });
});
