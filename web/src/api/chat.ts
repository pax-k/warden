import type { PageContext } from "../components/chat-context";
import { ApiError, request } from "./client";
import type { Card } from "./gen/chat";
import type { ChatToolCall as ToolCall } from "./gen/module";
import type { Conversation } from "./gen/store";

export interface ChatInfo {
  enabled: boolean;
  provider?: string;
  tokens_used_today?: number;
  daily_token_budget?: number;
}

export type { Card } from "./gen/chat";
export type { ChatToolCall as ToolCall } from "./gen/module";
export type { Conversation } from "./gen/store";

export interface ToolResultView {
  call_id: string;
  name: string;
  ok: boolean;
  summary: string;
  card?: Card;
}

export type ChatRow =
  | { seq: number; role: "user"; created: string; view: { text: string; context?: PageContext } }
  | {
      seq: number;
      role: "assistant";
      created: string;
      view: { text: string; calls?: ToolCall[]; stop: string };
    }
  | { seq: number; role: "tool"; created: string; view: { results: ToolResultView[] } };

export type ChatEvent =
  | { type: "text" | "thinking"; text: string }
  | { type: "tool_start"; id: string; name: string; input?: unknown }
  | { type: "tool_end"; id: string; name: string; ok: boolean; summary?: string; card?: Card }
  | { type: "usage"; tokens_in?: number; tokens_out?: number }
  | { type: "done"; stop: string }
  | { type: "error"; message: string };

export const chatApi = {
  info: () => request<ChatInfo>("GET", "/v1/chat"),
  conversations: () => request<Conversation[]>("GET", "/v1/chat/conversations"),
  create: () => request<Conversation>("POST", "/v1/chat/conversations"),
  get: (id: string) =>
    request<{ conversation: Conversation; messages: ChatRow[] }>("GET", `/v1/chat/conversations/${id}`),
  remove: (id: string) => request<unknown>("DELETE", `/v1/chat/conversations/${id}`),
  cancel: (id: string) => request<{ cancelled: boolean }>("POST", `/v1/chat/conversations/${id}/cancel`),
};

/**
 * Sends a message and reads the answer as it streams. The endpoint replies
 * with Server-Sent Events on a POST, which EventSource cannot do, so the
 * stream is read from fetch directly.
 */
export async function sendMessage(
  convId: string,
  text: string,
  context: PageContext | undefined,
  onEvent: (ev: ChatEvent) => void,
  signal: AbortSignal,
): Promise<void> {
  const resp = await fetch(`/api/v1/chat/conversations/${convId}/messages`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, context }),
    signal,
  });
  if (!resp.ok || !resp.body) {
    let msg = `${resp.status} ${resp.statusText}`;
    try {
      msg = ((await resp.json()) as { error?: string }).error ?? msg;
    } catch {
      // keep the status text
    }
    throw new ApiError(resp.status, msg);
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let i = buf.indexOf("\n\n");
    while (i >= 0) {
      const frame = buf.slice(0, i);
      buf = buf.slice(i + 2);
      for (const line of frame.split("\n")) {
        if (!line.startsWith("data: ")) continue;
        try {
          onEvent(JSON.parse(line.slice(6)) as ChatEvent);
        } catch {
          // ignore a malformed frame rather than abort the answer
        }
      }
      i = buf.indexOf("\n\n");
    }
  }
}
