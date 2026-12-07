/**
 * Feishu (飞书 / Lark) adapter: receives messages and card button presses over Feishu's
 * binary `pbbp2` WebSocket long connection (no public webhook URL needed) and replies via
 * the Open Platform REST API using Schema 2.0 interactive cards.
 */
import type {
  ChannelAdapter,
  ChannelButton,
  ChannelCallback,
  ChannelEvent,
  ChannelFile,
  ChannelHttp,
  ChannelImage,
  ChannelMessage,
  ChannelPoll,
} from "./adapter";
import type { Pbbp2Frame } from "./feishu-pbbp2";
import { Buffer } from "node:buffer";
import { randomUUID } from "node:crypto";
import {
  ChannelAuthError,
  ChannelFileUnavailableError,
  ChannelRateLimitedError,
} from "./adapter";
import {
  decodeFrame,
  encodeFrame,
  FrameAssembler,
  getHeader,
} from "./feishu-pbbp2";

const DEFAULT_BASE_URL = "https://open.feishu.cn";
const BASE_HOST = /^(?:[\w-]+\.)*(?:feishu\.cn|larksuite\.com)$/i;
const TOKEN_FORMAT = /^cli_[a-zA-Z0-9]+:[\x21-\x7E]{8,}$/;
const SENDER_FORMAT = /^ou_[a-zA-Z0-9]{16,64}$/;
const COMMAND_FORMAT = /^\s*\/(\w{1,32})(?:\s([\s\S]*))?$/;

const MAX_TEXT = 4000;
const DEFAULT_LONG_POLL_MS = 25_000;
const DEFAULT_RECONNECT_DELAY_MS = 1_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;
const DEFAULT_PING_INTERVAL_MS = 120_000;
const DEFAULT_CALLBACK_ACK_TIMEOUT_MS = 2_500;
const MAX_RECONNECTS = 3;
const UPLOAD_TIMEOUT_MS = 5 * 60_000;
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const MAX_FILE_BYTES = 30 * 1024 * 1024;
const MAX_DEDUP_ENTRIES = 2000;
const MAX_CARD_CACHE = 500;

const FRAME_CONTROL = 0;
const FRAME_DATA = 1;

const IMAGE_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/bmp",
]);

const AUTH_ERROR_CODES = new Set([10002, 10003, 10014, 20001]);
const TOKEN_EXPIRED_CODES = new Set([99991663, 99991664]);
const RATE_LIMIT_CODE = 99991400;
const PERMISSION_DENIED_CODE = 99991672;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** What the adapter needs of a WebSocket; Bun's `WebSocket` satisfies this. */
export interface FeishuSocket {
  binaryType?: string;
  onmessage: ((event: { data: unknown }) => void) | null;
  onclose: ((event: { code: number }) => void) | null;
  send: (data: Uint8Array | string) => void;
  close: (code?: number) => void;
}

export interface FeishuOptions {
  /** Test only: custom WebSocket factory. */
  connect?: ((url: string) => FeishuSocket) | undefined;
  /** Test only: override REST and WS endpoint base URL. */
  apiBase?: string | undefined;
  longPollMs?: number | undefined;
  reconnectDelayMs?: number | undefined;
  connectTimeoutMs?: number | undefined;
  pingIntervalMs?: number | undefined;
  callbackAckTimeoutMs?: number | undefined;
}

interface FeishuApiResponse<T = unknown> {
  code?: number;
  msg?: string;
  data?: T;
  bot?: { open_id?: string };
  tenant_access_token?: string;
  expire?: number;
  URL?: string;
  ClientConfig?: FeishuClientConfig;
}

interface FeishuClientConfig {
  PingInterval?: number;
  ReconnectCount?: number;
  ReconnectInterval?: number;
  ReconnectNonce?: number;
}

interface FeishuMessageEvent {
  sender?: {
    sender_id?: { open_id?: string };
    sender_type?: string;
  };
  message?: {
    message_id?: string;
    chat_id?: string;
    chat_type?: string;
    message_type?: string;
    content?: string;
    mentions?: {
      key?: string;
      id?: { open_id?: string };
      name?: string;
    }[];
  };
}

interface FeishuCardActionEvent {
  operator?: {
    open_id?: string;
  };
  action?: {
    value?: unknown;
  };
  context?: {
    open_message_id?: string;
    open_chat_id?: string;
  };
  open_message_id?: string;
}

class FeishuApiError extends Error {
  readonly status: number;
  readonly code: number | undefined;

  constructor(message: string, status: number, code?: number) {
    super(message);
    this.name = "FeishuApiError";
    this.status = status;
    this.code = code;
  }
}

export function parseFeishuBaseUrl(raw: string | undefined): string {
  const trimmed = raw?.trim() ?? "";
  if (trimmed === "") return DEFAULT_BASE_URL;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error("Feishu gateway address is not a valid URL");
  }
  if (url.protocol !== "https:") {
    throw new Error("Feishu gateway address must use https:");
  }
  if (url.username !== "" || url.password !== "") {
    throw new Error("Feishu gateway address must not contain credentials");
  }
  if (!BASE_HOST.test(url.hostname)) {
    throw new Error(
      "Feishu gateway address must be under feishu.cn or larksuite.com",
    );
  }
  return url.origin;
}

function splitToken(token: string): { appId: string; appSecret: string } {
  const sep = token.indexOf(":");
  if (sep <= 0) {
    throw new Error(
      "The token is not a Feishu app credential (expected app_id:app_secret)",
    );
  }
  return {
    appId: token.slice(0, sep),
    appSecret: token.slice(sep + 1),
  };
}

function validateWsUrl(raw: string, apiBase: string | undefined): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("Feishu returned a WebSocket endpoint that is not a URL");
  }
  if (url.username !== "" || url.password !== "") {
    throw new Error("Feishu WebSocket endpoint must not contain credentials");
  }
  if (apiBase !== undefined) {
    const baseHost = new URL(apiBase).host;
    if (
      url.host === baseHost &&
      (url.protocol === "ws:" || url.protocol === "wss:")
    ) {
      return url.toString();
    }
  }
  if (url.protocol !== "wss:" || !BASE_HOST.test(url.hostname)) {
    throw new Error(
      "Feishu WebSocket endpoint must use wss:// under feishu.cn or larksuite.com",
    );
  }
  return url.toString();
}

function parseRetryAfterMs(headers: Headers): number {
  const raw = headers.get("retry-after");
  if (raw === null) return 1000;
  const seconds = Number(raw);
  return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : 1000;
}

class TokenManager {
  private readonly http: ChannelHttp;
  private readonly base: string;
  private readonly appId: string;
  private readonly appSecret: string;
  private cachedToken: string | undefined;
  private expiresAt = 0;
  private inflight: Promise<string> | undefined;

  constructor(
    http: ChannelHttp,
    base: string,
    appId: string,
    appSecret: string,
  ) {
    this.http = http;
    this.base = base;
    this.appId = appId;
    this.appSecret = appSecret;
  }

  invalidate(): void {
    this.cachedToken = undefined;
    this.expiresAt = 0;
  }

  async getToken(): Promise<string> {
    if (this.cachedToken !== undefined && Date.now() < this.expiresAt) {
      return this.cachedToken;
    }
    if (this.inflight !== undefined) {
      return await this.inflight;
    }
    this.inflight = this.fetchToken().finally(() => {
      this.inflight = undefined;
    });
    return await this.inflight;
  }

  private async fetchToken(): Promise<string> {
    const response = await this.http(
      `${this.base}/open-apis/auth/v3/tenant_access_token/internal`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          app_id: this.appId,
          app_secret: this.appSecret,
        }),
      },
    );
    if (response.status === 429) {
      throw new ChannelRateLimitedError(parseRetryAfterMs(response.headers));
    }
    let body: FeishuApiResponse = {};
    try {
      body = JSON.parse(response.text) as FeishuApiResponse;
    } catch {
      throw new FeishuApiError(
        `Feishu token request returned unreadable response (HTTP ${response.status})`,
        response.status,
      );
    }
    if (body.code === RATE_LIMIT_CODE) {
      throw new ChannelRateLimitedError(parseRetryAfterMs(response.headers));
    }
    if (
      (body.code !== undefined && AUTH_ERROR_CODES.has(body.code)) ||
      response.status === 401
    ) {
      throw new ChannelAuthError(
        `Feishu rejected the app credentials (code ${body.code ?? response.status}); enter the token again`,
      );
    }
    if (
      response.status < 200 ||
      response.status >= 300 ||
      (body.code !== undefined && body.code !== 0) ||
      !body.tenant_access_token
    ) {
      throw new FeishuApiError(
        `Feishu token request failed (HTTP ${response.status}${body.code === undefined ? "" : `, code ${body.code}`}): ${body.msg ?? "no description"}`,
        response.status,
        body.code,
      );
    }
    const expireSec = body.expire ?? 7200;
    const leadMs =
      expireSec > 600 ? 5 * 60_000 : Math.floor((expireSec * 1000) / 2);
    this.cachedToken = body.tenant_access_token;
    this.expiresAt = Date.now() + Math.max(0, expireSec * 1000 - leadMs);
    return this.cachedToken;
  }
}

async function multipartBody(
  form: FormData,
): Promise<{ headers: Record<string, string>; body: Uint8Array }> {
  const req = new Request("http://form.invalid", {
    method: "POST",
    body: form,
  });
  return {
    headers: { "content-type": req.headers.get("content-type")! },
    body: new Uint8Array(await req.arrayBuffer()),
  };
}

async function apiCall<T>(
  http: ChannelHttp,
  tokens: TokenManager,
  base: string,
  what: string,
  method: "GET" | "POST" | "PUT" | "PATCH",
  path: string,
  params?: Record<string, unknown> | FormData,
  timeoutMs?: number,
): Promise<T> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const bearer = await tokens.getToken();
    const request: {
      headers: Record<string, string>;
      body: string | Uint8Array | undefined;
    } =
      params === undefined
        ? { headers: {}, body: undefined }
        : params instanceof FormData
          ? await multipartBody(params)
          : {
              headers: { "content-type": "application/json" },
              body: JSON.stringify(params),
            };
    const response = await http(`${base}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${bearer}`,
        ...request.headers,
      },
      ...(request.body === undefined ? {} : { body: request.body }),
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
    });
    if (response.status === 429) {
      throw new ChannelRateLimitedError(parseRetryAfterMs(response.headers));
    }
    let reply: FeishuApiResponse<T> = {};
    if (response.text !== "") {
      try {
        reply = JSON.parse(response.text) as FeishuApiResponse<T>;
      } catch {
        throw new FeishuApiError(
          `Feishu ${what} returned an unreadable response (HTTP ${response.status})`,
          response.status,
        );
      }
    }
    if (reply.code === RATE_LIMIT_CODE) {
      throw new ChannelRateLimitedError(parseRetryAfterMs(response.headers));
    }
    if (
      attempt === 0 &&
      reply.code !== undefined &&
      TOKEN_EXPIRED_CODES.has(reply.code)
    ) {
      tokens.invalidate();
      continue;
    }
    if (
      (reply.code !== undefined && AUTH_ERROR_CODES.has(reply.code)) ||
      response.status === 401
    ) {
      throw new ChannelAuthError(
        `Feishu rejected the credentials during ${what} (code ${reply.code ?? response.status}); enter the token again`,
      );
    }
    if (
      response.status < 200 ||
      response.status >= 300 ||
      (reply.code !== undefined && reply.code !== 0)
    ) {
      throw new FeishuApiError(
        `Feishu ${what} failed (HTTP ${response.status}${reply.code === undefined ? "" : `, code ${reply.code}`}): ${reply.msg ?? "no description"}`,
        response.status,
        reply.code,
      );
    }
    return reply as unknown as T;
  }
  throw new FeishuApiError(`Feishu ${what} failed after token refresh`, 401);
}

function buildCard(
  text: string,
  buttons?: readonly (readonly ChannelButton[])[],
): Record<string, unknown> {
  const elements: Record<string, unknown>[] = [
    { tag: "markdown", content: text },
  ];
  if (buttons !== undefined) {
    for (const row of buttons) {
      if (row.length === 0) continue;
      elements.push({
        tag: "action",
        actions: row.map((button) => ({
          tag: "button",
          text: { tag: "plain_text", content: button.label },
          type: "default",
          behaviors: [{ type: "callback", value: { data: button.data } }],
        })),
      });
    }
  }
  return {
    schema: "2.0",
    body: { elements },
  };
}

function fileTypeFor(name: string): string {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  if (ext === "opus") return "opus";
  if (ext === "mp4") return "mp4";
  if (ext === "pdf") return "pdf";
  if (ext === "doc" || ext === "docx") return "doc";
  if (ext === "xls" || ext === "xlsx") return "xls";
  if (ext === "ppt" || ext === "pptx") return "ppt";
  return "stream";
}

function downloadResource(
  http: ChannelHttp,
  tokens: TokenManager,
  base: string,
  messageId: string,
  imageKey: string,
): (maxBytes: number) => Promise<Uint8Array> {
  return async (maxBytes) => {
    const tooLarge = new ChannelFileUnavailableError(
      `image not saved: over the ${Math.floor(maxBytes / (1024 * 1024))} MB the host keeps`,
    );
    for (let attempt = 0; attempt < 2; attempt++) {
      const bearer = await tokens.getToken();
      const response = await http(
        `${base}/open-apis/im/v1/messages/${encodeURIComponent(messageId)}/resources/${encodeURIComponent(imageKey)}?type=image`,
        {
          method: "GET",
          headers: { authorization: `Bearer ${bearer}` },
          maxBytes,
        },
      );
      if (response.status === 401 && attempt === 0) {
        tokens.invalidate();
        continue;
      }
      if (response.status >= 400 && response.status < 500) {
        throw new ChannelFileUnavailableError(
          "image not saved: Feishu would not give the file",
        );
      }
      if (response.status !== 200) {
        throw new Error(
          `Feishu image download failed (HTTP ${response.status})`,
        );
      }
      if (response.bytes.byteLength > maxBytes) throw tooLarge;
      if (response.bytes.byteLength === 0) {
        throw new ChannelFileUnavailableError(
          "image not saved: Feishu sent an empty file",
        );
      }
      return response.bytes;
    }
    throw new ChannelFileUnavailableError(
      "image not saved: Feishu would not give the file",
    );
  };
}

function parsePostContent(
  raw: Record<string, unknown>,
  http: ChannelHttp,
  tokens: TokenManager,
  base: string,
  messageId: string,
): { text: string; images: ChannelImage[] } {
  const postBody = Array.isArray(raw.content)
    ? raw
    : (Object.values(raw).find(
        (v): v is Record<string, unknown> =>
          typeof v === "object" &&
          v !== null &&
          Array.isArray((v as Record<string, unknown>).content),
      ) ?? raw);
  const title = typeof postBody.title === "string" ? postBody.title.trim() : "";
  const lines: string[] = [];
  if (title !== "") lines.push(title);
  const images: ChannelImage[] = [];
  const paragraphs = Array.isArray(postBody.content) ? postBody.content : [];
  for (const para of paragraphs) {
    if (!Array.isArray(para)) continue;
    let line = "";
    for (const node of para) {
      if (typeof node !== "object" || node === null) continue;
      const item = node as Record<string, unknown>;
      const tag = item.tag;
      if (tag === "text" && typeof item.text === "string") {
        line += item.text;
      } else if (tag === "a") {
        const label =
          typeof item.text === "string"
            ? item.text
            : typeof item.href === "string"
              ? item.href
              : "";
        line += label;
      } else if (tag === "at") {
        const name = typeof item.user_name === "string" ? item.user_name : "";
        if (name !== "") line += `@${name}`;
      } else if (tag === "img" && typeof item.image_key === "string") {
        const key = item.image_key;
        images.push({
          name: `${key}.png`,
          contentType: "image/png",
          download: downloadResource(http, tokens, base, messageId, key),
        });
      }
    }
    if (line !== "") lines.push(line);
  }
  return { text: lines.join("\n"), images };
}

function parseMessageEvent(
  payload: FeishuMessageEvent,
  botOpenId: string,
  guilds: boolean,
  http: ChannelHttp,
  tokens: TokenManager,
  base: string,
): ChannelMessage | undefined {
  const sender = payload.sender;
  const message = payload.message;
  if (sender === undefined || message === undefined) return undefined;
  if (sender.sender_type === "app") return undefined;
  const senderId = sender.sender_id?.open_id;
  if (senderId === undefined || senderId === "" || senderId === botOpenId) {
    return undefined;
  }
  const messageId = message.message_id;
  if (messageId === undefined || messageId === "") return undefined;
  const isGroup = message.chat_type === "group";
  if (isGroup) {
    if (!guilds) return undefined;
    const mentionedBot =
      message.mentions?.some((m) => m.id?.open_id === botOpenId) === true;
    if (!mentionedBot) return undefined;
  }

  let contentObj: Record<string, unknown> = {};
  if (typeof message.content === "string" && message.content !== "") {
    try {
      contentObj = JSON.parse(message.content) as Record<string, unknown>;
    } catch {
      return undefined;
    }
  }

  let text = "";
  let images: ChannelImage[] = [];

  if (message.message_type === "text") {
    text = typeof contentObj.text === "string" ? contentObj.text : "";
  } else if (message.message_type === "image") {
    const imageKey =
      typeof contentObj.image_key === "string" ? contentObj.image_key : "";
    if (imageKey === "") return undefined;
    images = [
      {
        name: `${imageKey}.png`,
        contentType: "image/png",
        download: downloadResource(http, tokens, base, messageId, imageKey),
      },
    ];
  } else if (message.message_type === "post") {
    const parsed = parsePostContent(contentObj, http, tokens, base, messageId);
    text = parsed.text;
    images = parsed.images;
  } else {
    return undefined;
  }

  if (isGroup) {
    text = text.replaceAll(/@_user_\d+/g, "").trim();
  }
  if (text === "" && images.length === 0) return undefined;

  const commandMatch = COMMAND_FORMAT.exec(text);
  return {
    kind: "message",
    id: messageId,
    cursor: messageId,
    senderId,
    senderName: senderId,
    text,
    ...(isGroup && message.chat_id !== undefined
      ? { chat: message.chat_id }
      : {}),
    ...(images.length === 0 ? {} : { images }),
    ...(commandMatch === null
      ? {}
      : {
          command: {
            name: commandMatch[1]!.toLowerCase(),
            args: (commandMatch[2] ?? "").trim(),
          },
        }),
  };
}

function toUint8Array(data: unknown): Uint8Array | undefined {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(data)) {
    return new Uint8Array(data);
  }
  return undefined;
}

async function lookupUser(
  http: ChannelHttp,
  tokens: TokenManager,
  base: string,
  senderId: string,
): Promise<
  | {
      name?: string;
      en_name?: string;
      avatar?: {
        avatar_origin?: string;
        avatar_240?: string;
        avatar_72?: string;
      };
    }
  | undefined
> {
  try {
    const res = await apiCall<{
      data?: {
        user?: {
          name?: string;
          en_name?: string;
          avatar?: {
            avatar_origin?: string;
            avatar_240?: string;
            avatar_72?: string;
          };
        };
      };
    }>(
      http,
      tokens,
      base,
      "user lookup",
      "GET",
      `/open-apis/contact/v3/users/${encodeURIComponent(senderId)}?user_id_type=open_id`,
    );
    return res.data?.user;
  } catch (error) {
    if (
      error instanceof FeishuApiError &&
      (error.status === 403 ||
        error.status === 404 ||
        error.code === PERMISSION_DENIED_CODE)
    ) {
      return undefined;
    }
    throw error;
  }
}

export function createFeishuAdapter(
  options: FeishuOptions = {},
): ChannelAdapter {
  const longPollMs = options.longPollMs ?? DEFAULT_LONG_POLL_MS;
  const reconnectDelayMs =
    options.reconnectDelayMs ?? DEFAULT_RECONNECT_DELAY_MS;
  const connectTimeoutMs =
    options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const callbackAckTimeoutMs =
    options.callbackAckTimeoutMs ?? DEFAULT_CALLBACK_ACK_TIMEOUT_MS;
  const connect =
    options.connect ??
    ((url: string) => new WebSocket(url) as unknown as FeishuSocket);

  const resolveBase = (baseUrl: string | undefined): string =>
    options.apiBase !== undefined
      ? options.apiBase.replace(/\/+$/, "")
      : parseFeishuBaseUrl(baseUrl);

  return {
    platform: "feishu",
    name: "Feishu",
    maxText: MAX_TEXT,
    maxCommands: 0,
    commandMenu: false,
    buttons: true,
    guilds: true,
    parseBaseUrl: parseFeishuBaseUrl,
    parseToken: (raw) => {
      const token = raw.trim();
      if (!TOKEN_FORMAT.test(token)) {
        throw new Error(
          "The token is not a Feishu app credential (expected cli_xxx:app_secret)",
        );
      }
      return token;
    },
    parseSender: (raw) => {
      const id = raw.trim();
      if (!SENDER_FORMAT.test(id)) {
        throw new Error(
          `Sender "${id}" is not a Feishu open_id (expected ou_ followed by 16-64 alphanumeric characters)`,
        );
      }
      return id;
    },
    avatar: async ({ token, baseUrl, http, senderId, maxBytes }) => {
      const { appId, appSecret } = splitToken(token);
      const base = resolveBase(baseUrl);
      const tokens = new TokenManager(http, base, appId, appSecret);
      const user = await lookupUser(http, tokens, base, senderId);
      const avatarUrl =
        user?.avatar?.avatar_origin ??
        user?.avatar?.avatar_240 ??
        user?.avatar?.avatar_72;
      if (avatarUrl === undefined || avatarUrl === "") return undefined;
      const response = await http(avatarUrl, { method: "GET", maxBytes });
      if (response.status !== 200) return undefined;
      const contentType =
        response.headers.get("content-type")?.split(";")[0]?.trim() ||
        "image/png";
      return { contentType, bytes: response.bytes };
    },
    displayName: async ({ token, baseUrl, http, senderId }) => {
      const { appId, appSecret } = splitToken(token);
      const base = resolveBase(baseUrl);
      const tokens = new TokenManager(http, base, appId, appSecret);
      const user = await lookupUser(http, tokens, base, senderId);
      const name = user?.name ?? user?.en_name;
      return name === undefined || name === "" ? undefined : name;
    },
    open: async ({ token, baseUrl, guilds = false, http, warn }) => {
      const { appId, appSecret } = splitToken(token);
      const base = resolveBase(baseUrl);
      const tokens = new TokenManager(http, base, appId, appSecret);

      const botInfo = await apiCall<FeishuApiResponse>(
        http,
        tokens,
        base,
        "bot info",
        "GET",
        "/open-apis/bot/v3/info/",
      );
      const botOpenId = botInfo.bot?.open_id ?? "";

      const fetchEndpoint = async (): Promise<{
        wsUrl: string;
        pingIntervalMs: number;
      }> => {
        const res = await http(`${base}/callback/ws/endpoint`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ AppID: appId, AppSecret: appSecret }),
        });
        if (res.status === 429) {
          throw new ChannelRateLimitedError(parseRetryAfterMs(res.headers));
        }
        let body: FeishuApiResponse<{
          URL?: string;
          ClientConfig?: FeishuClientConfig;
        }> = {};
        try {
          body = JSON.parse(res.text) as typeof body;
        } catch {
          throw new FeishuApiError(
            `Feishu WS endpoint returned unreadable response (HTTP ${res.status})`,
            res.status,
          );
        }
        if (body.code === RATE_LIMIT_CODE) {
          throw new ChannelRateLimitedError(parseRetryAfterMs(res.headers));
        }
        if (
          (body.code !== undefined && AUTH_ERROR_CODES.has(body.code)) ||
          res.status === 401
        ) {
          throw new ChannelAuthError(
            `Feishu rejected the app credentials (code ${body.code ?? res.status}); enter the token again`,
          );
        }
        if (
          res.status < 200 ||
          res.status >= 300 ||
          (body.code !== undefined && body.code !== 0)
        ) {
          throw new FeishuApiError(
            `Feishu WS endpoint lookup failed (HTTP ${res.status}${body.code === undefined ? "" : `, code ${body.code}`}): ${body.msg ?? "no description"}`,
            res.status,
            body.code,
          );
        }
        const rawUrl = body.data?.URL ?? body.URL;
        if (!rawUrl) {
          throw new Error("Feishu WS endpoint response did not include a URL");
        }
        const cfg = body.data?.ClientConfig ?? body.ClientConfig;
        const pingSec = cfg?.PingInterval;
        const pingMs =
          options.pingIntervalMs ??
          (typeof pingSec === "number" && pingSec > 0
            ? pingSec * 1000
            : DEFAULT_PING_INTERVAL_MS);
        return {
          wsUrl: validateWsUrl(rawUrl, options.apiBase),
          pingIntervalMs: pingMs,
        };
      };

      const initialEndpoint = await fetchEndpoint();

      const queue: ChannelEvent[] = [];
      const seenIds = new Set<string>();
      const cardTextCache = new Map<string, string>();
      const clearedMessages = new Set<string>();
      const pendingCallbacks = new Map<
        string,
        {
          messageRef: string;
          resolve: (text: string | undefined) => void;
        }
      >();
      const assembler = new FrameAssembler();

      let failure: Error | undefined;
      let wake: (() => void) | undefined;
      let closed = false;
      let cursorCounter = 0;

      const recordDedup = (id: string): boolean => {
        if (seenIds.has(id)) return false;
        if (seenIds.size >= MAX_DEDUP_ENTRIES) {
          const oldest = seenIds.values().next().value;
          if (oldest !== undefined) seenIds.delete(oldest);
        }
        seenIds.add(id);
        return true;
      };

      const cacheCardText = (messageId: string, text: string): void => {
        if (cardTextCache.size >= MAX_CARD_CACHE) {
          const oldest = cardTextCache.keys().next().value;
          if (oldest !== undefined) cardTextCache.delete(oldest);
        }
        cardTextCache.set(messageId, text);
      };

      const pushEvent = (event: ChannelEvent): void => {
        queue.push(event);
        wake?.();
      };

      let socket: FeishuSocket | undefined;
      let pingTimer: ReturnType<typeof setInterval> | undefined;
      let currentPingMs = initialEndpoint.pingIntervalMs;
      let reconnectAttempts = 0;
      let reconnectTimer: ReturnType<typeof setTimeout> | undefined;

      const sendAck = (
        ws: FeishuSocket,
        frame: Pbbp2Frame,
        body: unknown,
      ): void => {
        const ackFrame: Pbbp2Frame = {
          SeqID: frame.SeqID,
          LogID: frame.LogID,
          service: frame.service,
          method: frame.method,
          headers: frame.headers.map((h) => ({ ...h })),
          payload: textEncoder.encode(JSON.stringify(body)),
        };
        ws.send(encodeFrame(ackFrame));
      };

      const stopPing = (): void => {
        if (pingTimer !== undefined) {
          clearInterval(pingTimer);
          pingTimer = undefined;
        }
      };

      const startPing = (ws: FeishuSocket, serviceId: number): void => {
        stopPing();
        const sendPing = (): void => {
          if (closed || ws !== socket) return;
          ws.send(
            encodeFrame({
              SeqID: 0n,
              LogID: 0n,
              service: serviceId,
              method: FRAME_CONTROL,
              headers: [{ key: "type", value: "ping" }],
            }),
          );
        };
        pingTimer = setInterval(sendPing, currentPingMs);
      };

      const handleDataFrame = (ws: FeishuSocket, frame: Pbbp2Frame): void => {
        const reassembled = assembler.feed(frame);
        if (reassembled === undefined) return;
        const msgType = getHeader(frame, "type");
        let parsed: Record<string, unknown>;
        try {
          parsed = JSON.parse(textDecoder.decode(reassembled)) as Record<
            string,
            unknown
          >;
        } catch {
          warn("Feishu WebSocket frame contained invalid JSON payload");
          return;
        }

        if (msgType === "event") {
          sendAck(ws, frame, { code: 200 });
          const header = parsed.header as
            | { event_id?: string; event_type?: string }
            | undefined;
          const eventId = header?.event_id;
          if (eventId !== undefined && !recordDedup(eventId)) return;
          if (header?.event_type !== "im.message.receive_v1") return;
          const eventBody = parsed.event as FeishuMessageEvent | undefined;
          if (eventBody === undefined) return;
          const msgId = eventBody.message?.message_id;
          if (msgId !== undefined && !recordDedup(msgId)) return;
          const event = parseMessageEvent(
            eventBody,
            botOpenId,
            guilds,
            http,
            tokens,
            base,
          );
          if (event !== undefined) pushEvent(event);
          return;
        }

        if (msgType === "card") {
          const eventBody = (parsed.event ?? parsed) as FeishuCardActionEvent;
          const header = parsed.header as { event_id?: string } | undefined;
          const operatorId = eventBody.operator?.open_id;
          const messageRef =
            eventBody.context?.open_message_id ?? eventBody.open_message_id;
          if (
            operatorId === undefined ||
            operatorId === "" ||
            messageRef === undefined ||
            messageRef === ""
          ) {
            sendAck(ws, frame, { code: 200 });
            return;
          }
          const rawValue = eventBody.action?.value;
          const data =
            typeof rawValue === "string"
              ? rawValue
              : typeof rawValue === "object" &&
                  rawValue !== null &&
                  typeof (rawValue as Record<string, unknown>).data === "string"
                ? ((rawValue as Record<string, unknown>).data as string)
                : rawValue === undefined
                  ? ""
                  : JSON.stringify(rawValue);
          const callbackId = header?.event_id ?? randomUUID();

          let settled = false;
          const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            pendingCallbacks.delete(callbackId);
            sendAck(ws, frame, { code: 200 });
          }, callbackAckTimeoutMs);

          pendingCallbacks.set(callbackId, {
            messageRef,
            resolve: (text) => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              pendingCallbacks.delete(callbackId);
              clearedMessages.add(messageRef);
              const cachedText = cardTextCache.get(messageRef) ?? "";
              const cardResp = {
                toast: { type: "info", content: text ?? "" },
                card: { type: "raw", data: buildCard(cachedText) },
              };
              sendAck(ws, frame, {
                code: 200,
                data: Buffer.from(JSON.stringify(cardResp)).toString("base64"),
              });
            },
          });

          const callbackEvent: ChannelCallback = {
            kind: "callback",
            id: callbackId,
            cursor: callbackId,
            senderId: operatorId,
            callbackId,
            data,
            messageRef,
          };
          pushEvent(callbackEvent);
        }
      };

      const connectWs = (wsUrl: string): void => {
        if (closed) return;
        const parsedUrl = new URL(wsUrl);
        const serviceId = Number(parsedUrl.searchParams.get("service_id") ?? 0);
        const ws = connect(wsUrl);
        ws.binaryType = "arraybuffer";
        socket = ws;

        let opened = false;
        const connectTimer = setTimeout(() => {
          if (!opened && ws === socket && !closed) {
            ws.close(4000);
          }
        }, connectTimeoutMs);

        ws.onmessage = (event) => {
          if (ws !== socket || closed) return;
          if (!opened) {
            opened = true;
            clearTimeout(connectTimer);
            reconnectAttempts = 0;
          }
          const bytes = toUint8Array(event.data);
          if (bytes === undefined) return;
          let frame: Pbbp2Frame;
          try {
            frame = decodeFrame(bytes);
          } catch {
            warn("Feishu WebSocket received malformed pbbp2 frame");
            return;
          }
          if (frame.method === FRAME_CONTROL) {
            const type = getHeader(frame, "type");
            if (type === "pong" && frame.payload !== undefined) {
              try {
                const cfg = JSON.parse(
                  textDecoder.decode(frame.payload),
                ) as FeishuClientConfig;
                if (
                  options.pingIntervalMs === undefined &&
                  typeof cfg.PingInterval === "number" &&
                  cfg.PingInterval > 0 &&
                  cfg.PingInterval * 1000 !== currentPingMs
                ) {
                  currentPingMs = cfg.PingInterval * 1000;
                  startPing(ws, Number.isFinite(serviceId) ? serviceId : 0);
                }
              } catch {
                // Ignore non-JSON pong payloads.
              }
            }
            return;
          }
          if (frame.method === FRAME_DATA) {
            handleDataFrame(ws, frame);
          }
        };

        ws.onclose = (event) => {
          clearTimeout(connectTimer);
          if (ws !== socket || closed) return;
          stopPing();
          reconnectAttempts++;
          if (reconnectAttempts > MAX_RECONNECTS) {
            failure = new Error(
              `Feishu WebSocket connection lost (code ${event.code})`,
            );
            wake?.();
            return;
          }
          warn(
            `Feishu WebSocket closed (code ${event.code}); reconnecting (${reconnectAttempts}/${MAX_RECONNECTS})`,
          );
          reconnectTimer = setTimeout(() => {
            if (closed) return;
            void fetchEndpoint()
              .then((next) => {
                currentPingMs = next.pingIntervalMs;
                connectWs(next.wsUrl);
              })
              .catch((error: unknown) => {
                failure =
                  error instanceof Error ? error : new Error(String(error));
                wake?.();
              });
          }, reconnectDelayMs);
        };

        startPing(ws, Number.isFinite(serviceId) ? serviceId : 0);
      };

      connectWs(initialEndpoint.wsUrl);

      const targetOf = (
        to: string,
        chat?: string | undefined,
      ): { receiveIdType: string; receiveId: string } =>
        chat !== undefined
          ? { receiveIdType: "chat_id", receiveId: chat }
          : { receiveIdType: "open_id", receiveId: to };

      const sendRawMessage = async (
        to: string,
        msgType: string,
        content: string,
        chat?: string | undefined,
      ): Promise<string | undefined> => {
        const { receiveIdType, receiveId } = targetOf(to, chat);
        const res = await apiCall<{ data?: { message_id?: string } }>(
          http,
          tokens,
          base,
          "send message",
          "POST",
          `/open-apis/im/v1/messages?receive_id_type=${receiveIdType}`,
          {
            receive_id: receiveId,
            msg_type: msgType,
            content,
          },
        );
        return res.data?.message_id;
      };

      return {
        kind: "poll",
        close: () => {
          closed = true;
          stopPing();
          if (reconnectTimer !== undefined) {
            clearTimeout(reconnectTimer);
          }
          for (const pending of pendingCallbacks.values()) {
            pending.resolve(undefined);
          }
          pendingCallbacks.clear();
          socket?.close(1000);
          wake?.();
        },
        baseline: async () => "0",
        poll: async (cursor): Promise<ChannelPoll> => {
          const parsedCursor = Number(cursor);
          if (Number.isInteger(parsedCursor) && parsedCursor > cursorCounter) {
            cursorCounter = parsedCursor;
          }
          if (queue.length === 0 && failure === undefined && !closed) {
            await new Promise<void>((resolve) => {
              const timer = setTimeout(done, longPollMs);
              function done(): void {
                clearTimeout(timer);
                wake = undefined;
                resolve();
              }
              wake = done;
            });
          }
          if (queue.length === 0 && failure !== undefined) {
            throw failure;
          }
          const events = queue.splice(0).map((event) => {
            cursorCounter++;
            return { ...event, cursor: String(cursorCounter) };
          });
          return { events, cursor: String(cursorCounter) };
        },
        setCommands: async () => {},
        send: async (to, text, buttons, chat) => {
          const card = buildCard(text, buttons);
          const messageId = await sendRawMessage(
            to,
            "interactive",
            JSON.stringify(card),
            chat,
          );
          if (messageId !== undefined) {
            cacheCardText(messageId, text);
          }
        },
        answer: async (callbackId, text) => {
          const pending = pendingCallbacks.get(callbackId);
          if (pending !== undefined) {
            pending.resolve(text);
          }
        },
        clearButtons: async (_to, messageRef) => {
          if (clearedMessages.has(messageRef)) return;
          const cachedText = cardTextCache.get(messageRef) ?? "";
          await apiCall<unknown>(
            http,
            tokens,
            base,
            "clear buttons",
            "PATCH",
            `/open-apis/im/v1/messages/${encodeURIComponent(messageRef)}`,
            { content: JSON.stringify(buildCard(cachedText)) },
          );
          clearedMessages.add(messageRef);
        },
        sendFile: async (to, file: ChannelFile, caption, chat) => {
          const isImage = IMAGE_TYPES.has(file.contentType);
          const maxBytes = isImage ? MAX_IMAGE_BYTES : MAX_FILE_BYTES;
          if (file.bytes.byteLength > maxBytes) {
            throw new Error(
              `${Math.ceil(file.bytes.byteLength / (1024 * 1024))} MB is over the ${maxBytes / (1024 * 1024)} MB Feishu takes for ${isImage ? "images" : "files"}`,
            );
          }
          if (caption !== "") {
            const captionCard = buildCard(caption);
            const msgId = await sendRawMessage(
              to,
              "interactive",
              JSON.stringify(captionCard),
              chat,
            );
            if (msgId !== undefined) cacheCardText(msgId, caption);
          }
          const form = new FormData();
          if (isImage) {
            form.append("image_type", "message");
            form.append(
              "image",
              new Blob([file.bytes], { type: file.contentType }),
              file.name,
            );
            const upload = await apiCall<{ data?: { image_key?: string } }>(
              http,
              tokens,
              base,
              "upload image",
              "POST",
              "/open-apis/im/v1/images",
              form,
              UPLOAD_TIMEOUT_MS,
            );
            const imageKey = upload.data?.image_key;
            if (!imageKey) {
              throw new Error(
                "Feishu image upload did not return an image_key",
              );
            }
            await sendRawMessage(
              to,
              "image",
              JSON.stringify({ image_key: imageKey }),
              chat,
            );
          } else {
            form.append("file_type", fileTypeFor(file.name));
            form.append("file_name", file.name);
            form.append(
              "file",
              new Blob([file.bytes], { type: file.contentType }),
              file.name,
            );
            const upload = await apiCall<{ data?: { file_key?: string } }>(
              http,
              tokens,
              base,
              "upload file",
              "POST",
              "/open-apis/im/v1/files",
              form,
              UPLOAD_TIMEOUT_MS,
            );
            const fileKey = upload.data?.file_key;
            if (!fileKey) {
              throw new Error("Feishu file upload did not return a file_key");
            }
            await sendRawMessage(
              to,
              "file",
              JSON.stringify({ file_key: fileKey }),
              chat,
            );
          }
        },
      };
    },
  };
}
