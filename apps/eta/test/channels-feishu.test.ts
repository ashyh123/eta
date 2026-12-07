import type { ChannelHttp } from "../src/channels/adapter";
import type { FeishuSocket } from "../src/channels/feishu";
import { Buffer } from "node:buffer";
import { describe, expect, it, vi } from "vitest";
import {
  ChannelAuthError,
  ChannelFileUnavailableError,
  ChannelRateLimitedError,
} from "../src/channels/adapter";
import {
  createFeishuAdapter,
  parseFeishuBaseUrl,
} from "../src/channels/feishu";
import { decodeFrame, encodeFrame } from "../src/channels/feishu-pbbp2";

const VALID_TOKEN = "cli_a1b2c3d4e5:superSecretValue123";
const SENDER_ID = "ou_1234567890abcdef1234";
const BOT_OPEN_ID = "ou_bot9876543210abcdef";

function createFakeSocket(): FeishuSocket & {
  sentFrames: ReturnType<typeof decodeFrame>[];
  emitFrame: (frame: Parameters<typeof encodeFrame>[0]) => void;
  emitClose: (code?: number) => void;
} {
  const sentFrames: ReturnType<typeof decodeFrame>[] = [];
  const socket: FeishuSocket & {
    sentFrames: ReturnType<typeof decodeFrame>[];
    emitFrame: (frame: Parameters<typeof encodeFrame>[0]) => void;
    emitClose: (code?: number) => void;
  } = {
    binaryType: "arraybuffer",
    onmessage: null,
    onclose: null,
    sentFrames,
    send: (data) => {
      if (data instanceof Uint8Array) {
        sentFrames.push(decodeFrame(data));
      }
    },
    close: () => {},
    emitFrame: (frame) => {
      socket.onmessage?.({ data: encodeFrame(frame) });
    },
    emitClose: (code = 1006) => {
      socket.onclose?.({ code });
    },
  };
  return socket;
}

function makeHttpResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
) {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return {
    status,
    text,
    bytes: new TextEncoder().encode(text),
    headers: new Headers(headers),
  };
}

describe("feishu adapter", () => {
  it("exposes expected metadata and validators", () => {
    const adapter = createFeishuAdapter();
    expect(adapter.platform).toBe("feishu");
    expect(adapter.name).toBe("Feishu");
    expect(adapter.maxText).toBe(4000);
    expect(adapter.maxCommands).toBe(0);
    expect(adapter.commandMenu).toBe(false);
    expect(adapter.buttons).toBe(true);
    expect(adapter.guilds).toBe(true);

    expect(adapter.parseToken(`  ${VALID_TOKEN}  `)).toBe(VALID_TOKEN);
    try {
      adapter.parseToken("bad-secret-value-xyz");
      expect.unreachable();
    } catch (error) {
      expect((error as Error).message).not.toContain("bad-secret-value-xyz");
    }

    expect(adapter.parseSender(` ${SENDER_ID} `)).toBe(SENDER_ID);
    expect(() => adapter.parseSender("invalid_user")).toThrow();

    expect(parseFeishuBaseUrl(undefined)).toBe("https://open.feishu.cn");
    expect(parseFeishuBaseUrl("")).toBe("https://open.feishu.cn");
    expect(parseFeishuBaseUrl("https://open.larksuite.com/open-apis")).toBe(
      "https://open.larksuite.com",
    );
    expect(() => parseFeishuBaseUrl("http://open.feishu.cn")).toThrow();
    expect(() =>
      parseFeishuBaseUrl("https://user:pass@open.feishu.cn"),
    ).toThrow();
    expect(() => parseFeishuBaseUrl("https://evil.example.com")).toThrow();
  });

  it("caches tenant_access_token, retries on expired token, and maps auth/rate-limit errors", async () => {
    let tokenCalls = 0;
    let infoCalls = 0;
    const http: ChannelHttp = async (url) => {
      if (url.endsWith("/open-apis/auth/v3/tenant_access_token/internal")) {
        tokenCalls++;
        return makeHttpResponse({
          code: 0,
          tenant_access_token: `t-${tokenCalls}`,
          expire: 7200,
        });
      }
      if (url.endsWith("/open-apis/bot/v3/info/")) {
        infoCalls++;
        if (infoCalls === 1) {
          return makeHttpResponse({ code: 99991663, msg: "token expired" });
        }
        return makeHttpResponse({ code: 0, bot: { open_id: BOT_OPEN_ID } });
      }
      if (url.endsWith("/callback/ws/endpoint")) {
        return makeHttpResponse({
          code: 0,
          data: {
            URL: "wss://msg-frontier.feishu.cn/ws/v2?service_id=12",
            ClientConfig: { PingInterval: 60 },
          },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const socket = createFakeSocket();
    const adapter = createFeishuAdapter({ connect: () => socket });
    const session = await adapter.open({
      token: VALID_TOKEN,
      http,
      warn: () => {},
    });
    expect(tokenCalls).toBe(2);
    expect(infoCalls).toBe(2);
    session.close?.();

    const badAuthHttp: ChannelHttp = async () =>
      makeHttpResponse({ code: 10014, msg: "app secret invalid" });
    await expect(
      adapter.open({ token: VALID_TOKEN, http: badAuthHttp, warn: () => {} }),
    ).rejects.toThrow(ChannelAuthError);

    const rateHttp: ChannelHttp = async () =>
      makeHttpResponse({ code: 99991400, msg: "rate limit" }, 429, {
        "retry-after": "3",
      });
    await expect(
      adapter.open({ token: VALID_TOKEN, http: rateHttp, warn: () => {} }),
    ).rejects.toThrow(ChannelRateLimitedError);
  });

  it("receives text, image, post, group mentions, deduplicates, and sends ACK", async () => {
    const http: ChannelHttp = async (url) => {
      if (url.endsWith("/tenant_access_token/internal")) {
        return makeHttpResponse({
          code: 0,
          tenant_access_token: "t-1",
          expire: 7200,
        });
      }
      if (url.endsWith("/bot/v3/info/")) {
        return makeHttpResponse({ code: 0, bot: { open_id: BOT_OPEN_ID } });
      }
      if (url.endsWith("/callback/ws/endpoint")) {
        return makeHttpResponse({
          code: 0,
          data: {
            URL: "ws://127.0.0.1:9999/ws?service_id=5",
            ClientConfig: { PingInterval: 120 },
          },
        });
      }
      if (url.includes("/resources/img_ok")) {
        return {
          status: 200,
          text: "",
          bytes: new Uint8Array([1, 2, 3, 4]),
          headers: new Headers(),
        };
      }
      if (url.includes("/resources/img_403")) {
        return makeHttpResponse("forbidden", 403);
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const socket = createFakeSocket();
    const adapter = createFeishuAdapter({
      apiBase: "http://127.0.0.1:9999",
      connect: () => socket,
      longPollMs: 50,
    });
    const session = await adapter.open({
      token: VALID_TOKEN,
      guilds: true,
      http,
      warn: () => {},
    });

    const emitEvent = (seq: bigint, eventId: string, body: unknown) => {
      socket.emitFrame({
        SeqID: seq,
        LogID: 1n,
        service: 5,
        method: 1,
        headers: [{ key: "type", value: "event" }],
        payload: new TextEncoder().encode(
          JSON.stringify({
            header: { event_id: eventId, event_type: "im.message.receive_v1" },
            event: body,
          }),
        ),
      });
    };

    // 1. Direct text command
    emitEvent(1n, "evt-1", {
      sender: { sender_id: { open_id: SENDER_ID }, sender_type: "user" },
      message: {
        message_id: "om_1",
        chat_type: "p2p",
        message_type: "text",
        content: JSON.stringify({ text: "  /help all" }),
      },
    });
    // Duplicate event_id should be ignored
    emitEvent(2n, "evt-1", {
      sender: { sender_id: { open_id: SENDER_ID }, sender_type: "user" },
      message: {
        message_id: "om_1",
        chat_type: "p2p",
        message_type: "text",
        content: JSON.stringify({ text: "/help all" }),
      },
    });
    // Bot's own message ignored
    emitEvent(3n, "evt-2", {
      sender: { sender_id: { open_id: BOT_OPEN_ID }, sender_type: "app" },
      message: {
        message_id: "om_2",
        chat_type: "p2p",
        message_type: "text",
        content: JSON.stringify({ text: "echo" }),
      },
    });
    // Group message without bot mention ignored
    emitEvent(4n, "evt-3", {
      sender: { sender_id: { open_id: SENDER_ID }, sender_type: "user" },
      message: {
        message_id: "om_3",
        chat_id: "oc_group1",
        chat_type: "group",
        message_type: "text",
        content: JSON.stringify({ text: "hello everyone" }),
      },
    });
    // Group message with bot mention strips @_user_1 and sets chat
    emitEvent(5n, "evt-4", {
      sender: { sender_id: { open_id: SENDER_ID }, sender_type: "user" },
      message: {
        message_id: "om_4",
        chat_id: "oc_group1",
        chat_type: "group",
        message_type: "text",
        content: JSON.stringify({ text: "@_user_1 summarize this" }),
        mentions: [{ key: "@_user_1", id: { open_id: BOT_OPEN_ID } }],
      },
    });
    // Post message with text + image
    emitEvent(6n, "evt-5", {
      sender: { sender_id: { open_id: SENDER_ID }, sender_type: "user" },
      message: {
        message_id: "om_5",
        chat_type: "p2p",
        message_type: "post",
        content: JSON.stringify({
          zh_cn: {
            title: "Report",
            content: [
              [
                { tag: "text", text: "See attached " },
                { tag: "img", image_key: "img_ok" },
                { tag: "img", image_key: "img_403" },
              ],
            ],
          },
        }),
      },
    });

    const polled = await session.poll("0");
    expect(polled.events).toHaveLength(3);
    expect(polled.events[0]).toMatchObject({
      kind: "message",
      id: "om_1",
      senderId: SENDER_ID,
      command: { name: "help", args: "all" },
    });
    expect(polled.events[1]).toMatchObject({
      kind: "message",
      id: "om_4",
      chat: "oc_group1",
      text: "summarize this",
    });
    const postMsg = polled.events[2];
    expect(postMsg?.kind).toBe("message");
    if (postMsg?.kind === "message") {
      expect(postMsg.text).toBe("Report\nSee attached ");
      expect(postMsg.images).toHaveLength(2);
      const bytes = await postMsg.images![0]!.download(1024);
      expect(bytes).toEqual(new Uint8Array([1, 2, 3, 4]));
      await expect(postMsg.images![1]!.download(1024)).rejects.toThrow(
        ChannelFileUnavailableError,
      );
    }

    // Immediate { code: 200 } ACKs were sent
    const acks = socket.sentFrames.filter((f) => f.method === 1);
    expect(acks.length).toBeGreaterThanOrEqual(5);
    const ackJson = JSON.parse(new TextDecoder().decode(acks[0]!.payload!));
    expect(ackJson).toEqual({ code: 200 });

    session.close?.();
  });

  it("handles card callbacks, answer() ACK with updated card, timeout ACK, and clearButtons", async () => {
    const requests: { method: string; url: string; body?: string }[] = [];
    const http: ChannelHttp = async (url, init) => {
      requests.push({
        method: init?.method ?? "GET",
        url,
        body: typeof init?.body === "string" ? init.body : undefined,
      });
      if (url.endsWith("/tenant_access_token/internal")) {
        return makeHttpResponse({
          code: 0,
          tenant_access_token: "t-1",
          expire: 7200,
        });
      }
      if (url.endsWith("/bot/v3/info/")) {
        return makeHttpResponse({ code: 0, bot: { open_id: BOT_OPEN_ID } });
      }
      if (url.endsWith("/callback/ws/endpoint")) {
        return makeHttpResponse({
          code: 0,
          data: { URL: "wss://open.feishu.cn/ws?service_id=1" },
        });
      }
      if (url.includes("/open-apis/im/v1/messages?")) {
        return makeHttpResponse({ code: 0, data: { message_id: "om_card_1" } });
      }
      if (url.includes("/open-apis/im/v1/messages/om_card_2")) {
        return makeHttpResponse({ code: 0 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const socket = createFakeSocket();
    const adapter = createFeishuAdapter({
      connect: () => socket,
      callbackAckTimeoutMs: 40,
      longPollMs: 50,
    });
    const session = await adapter.open({
      token: VALID_TOKEN,
      http,
      warn: () => {},
    });

    await session.send(SENDER_ID, "**Approve?**", [
      [{ label: "Yes", data: "confirm" }],
    ]);

    socket.emitFrame({
      SeqID: 10n,
      LogID: 1n,
      service: 1,
      method: 1,
      headers: [{ key: "type", value: "card" }],
      payload: new TextEncoder().encode(
        JSON.stringify({
          header: { event_id: "cb-1" },
          event: {
            operator: { open_id: SENDER_ID },
            action: { value: { data: "confirm" } },
            context: { open_message_id: "om_card_1" },
          },
        }),
      ),
    });

    const poll1 = await session.poll("0");
    expect(poll1.events[0]).toMatchObject({
      kind: "callback",
      senderId: SENDER_ID,
      callbackId: "cb-1",
      data: "confirm",
      messageRef: "om_card_1",
    });

    await session.answer("cb-1", "Confirmed");
    const cardAck = socket.sentFrames.find((f) => f.SeqID === 10n);
    expect(cardAck).toBeDefined();
    const ackBody = JSON.parse(new TextDecoder().decode(cardAck!.payload!));
    expect(ackBody.code).toBe(200);
    const decodedData = JSON.parse(
      Buffer.from(ackBody.data, "base64").toString("utf8"),
    );
    expect(decodedData.toast).toEqual({ type: "info", content: "Confirmed" });
    expect(decodedData.card.data.body.elements).toEqual([
      { tag: "markdown", content: "**Approve?**" },
    ]);

    // Already cleared by answer() -> should not PATCH
    await session.clearButtons(SENDER_ID, "om_card_1");
    expect(requests.some((r) => r.method === "PATCH")).toBe(false);

    // Timeout callback -> sends { code: 200 }, then clearButtons PATCHes
    socket.emitFrame({
      SeqID: 11n,
      LogID: 1n,
      service: 1,
      method: 1,
      headers: [{ key: "type", value: "card" }],
      payload: new TextEncoder().encode(
        JSON.stringify({
          header: { event_id: "cb-2" },
          event: {
            operator: { open_id: SENDER_ID },
            action: { value: "raw-data" },
            context: { open_message_id: "om_card_2" },
          },
        }),
      ),
    });
    await new Promise((r) => setTimeout(r, 70));
    const timeoutAck = socket.sentFrames.find((f) => f.SeqID === 11n);
    expect(JSON.parse(new TextDecoder().decode(timeoutAck!.payload!))).toEqual({
      code: 200,
    });
    await session.clearButtons(SENDER_ID, "om_card_2");
    expect(requests.some((r) => r.method === "PATCH")).toBe(true);

    session.close?.();
  });

  it("sends images and files with size checks and handles avatar/displayName permissions", async () => {
    const sentMessages: unknown[] = [];
    const http: ChannelHttp = async (url, init) => {
      if (url.endsWith("/tenant_access_token/internal")) {
        return makeHttpResponse({
          code: 0,
          tenant_access_token: "t-1",
          expire: 7200,
        });
      }
      if (url.endsWith("/bot/v3/info/")) {
        return makeHttpResponse({ code: 0, bot: { open_id: BOT_OPEN_ID } });
      }
      if (url.endsWith("/callback/ws/endpoint")) {
        return makeHttpResponse({
          code: 0,
          data: { URL: "wss://open.feishu.cn/ws?service_id=1" },
        });
      }
      if (url.endsWith("/open-apis/im/v1/images")) {
        return makeHttpResponse({
          code: 0,
          data: { image_key: "img_uploaded" },
        });
      }
      if (url.endsWith("/open-apis/im/v1/files")) {
        return makeHttpResponse({
          code: 0,
          data: { file_key: "file_uploaded" },
        });
      }
      if (url.includes("/open-apis/im/v1/messages?")) {
        sentMessages.push(JSON.parse(String(init?.body)));
        return makeHttpResponse({ code: 0, data: { message_id: "om_sent" } });
      }
      if (url.includes("/open-apis/contact/v3/users/")) {
        return makeHttpResponse({ code: 99991672, msg: "no permission" }, 403);
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const socket = createFakeSocket();
    const adapter = createFeishuAdapter({ connect: () => socket });
    expect(
      await adapter.displayName!({
        token: VALID_TOKEN,
        http,
        senderId: SENDER_ID,
      }),
    ).toBeUndefined();
    expect(
      await adapter.avatar!({
        token: VALID_TOKEN,
        http,
        senderId: SENDER_ID,
        maxBytes: 1024,
      }),
    ).toBeUndefined();

    const session = await adapter.open({
      token: VALID_TOKEN,
      http,
      warn: () => {},
    });
    await session.sendFile!(
      SENDER_ID,
      {
        name: "photo.png",
        contentType: "image/png",
        bytes: new Uint8Array([1, 2]),
      },
      "Here is a photo",
    );
    await session.sendFile!(
      SENDER_ID,
      {
        name: "doc.pdf",
        contentType: "application/pdf",
        bytes: new Uint8Array([3, 4]),
      },
      "",
      "oc_group",
    );
    expect(sentMessages).toHaveLength(3);
    expect(sentMessages[0]).toMatchObject({ msg_type: "interactive" });
    expect(sentMessages[1]).toMatchObject({ msg_type: "image" });
    expect(sentMessages[2]).toMatchObject({
      receive_id: "oc_group",
      msg_type: "file",
    });

    await expect(
      session.sendFile!(
        SENDER_ID,
        {
          name: "huge.png",
          contentType: "image/png",
          bytes: new Uint8Array(11 * 1024 * 1024),
        },
        "",
      ),
    ).rejects.toThrow(/10 MB/);

    session.close?.();
  });

  it("reconnects up to MAX_RECONNECTS and surfaces failure on poll()", async () => {
    const sockets: ReturnType<typeof createFakeSocket>[] = [];
    const http: ChannelHttp = async (url) => {
      if (url.endsWith("/tenant_access_token/internal")) {
        return makeHttpResponse({
          code: 0,
          tenant_access_token: "t-1",
          expire: 7200,
        });
      }
      if (url.endsWith("/bot/v3/info/")) {
        return makeHttpResponse({ code: 0, bot: { open_id: BOT_OPEN_ID } });
      }
      if (url.endsWith("/callback/ws/endpoint")) {
        return makeHttpResponse({
          code: 0,
          data: { URL: "wss://open.feishu.cn/ws?service_id=1" },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const warn = vi.fn();
    const adapter = createFeishuAdapter({
      connect: () => {
        const s = createFakeSocket();
        sockets.push(s);
        return s;
      },
      reconnectDelayMs: 10,
      longPollMs: 200,
    });
    const session = await adapter.open({ token: VALID_TOKEN, http, warn });

    for (let i = 0; i < 4; i++) {
      const current = sockets[sockets.length - 1]!;
      current.emitClose(1006);
      if (i < 3) {
        await new Promise((r) => setTimeout(r, 25));
      }
    }

    await expect(session.poll("0")).rejects.toThrow(
      /Feishu WebSocket connection lost/,
    );
    expect(warn).toHaveBeenCalledTimes(3);
    session.close?.();
  });
});
