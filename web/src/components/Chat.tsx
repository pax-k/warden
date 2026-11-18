import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useRouterState } from "@tanstack/react-router";
import {
  Check,
  ChevronRight,
  CircleAlert,
  Loader2,
  MessageSquarePlus,
  Send,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { type FormEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import Markdown from "react-markdown";
import { Textarea } from "@/components/ui/textarea";
import { type Card, type ChatEvent, type ChatRow, chatApi, sendMessage } from "../api/chat";
import { ApiError } from "../api/client";
import { useAction } from "../api/queries";
import { ActionCard } from "./ActionCard";
import type { AskFn, PageContext } from "./chat-context";
import { DraftById } from "./Drafts";
import { Button, cn, IpChip, Kbd } from "./kit";
import { WatchById } from "./Watches";

interface Step {
  id: string;
  name: string;
  input?: unknown;
  ok?: boolean;
  summary?: string;
  card?: Card;
}

type Block =
  | { kind: "user"; key: string; text: string; context?: PageContext }
  | { kind: "text"; key: string; text: string }
  | { kind: "tools"; key: string; steps: Step[] }
  | { kind: "note"; key: string; text: string; tone: "bad" | "muted" };

/** Turns stored rows into display blocks. */
function blocksFromRows(rows: ChatRow[]): Block[] {
  const out: Block[] = [];
  const inputs = new Map<string, unknown>();
  for (const r of rows) {
    if (r.role === "user") {
      out.push({ kind: "user", key: `u${r.seq}`, text: r.view.text, context: r.view.context });
    } else if (r.role === "assistant") {
      if (r.view.text) out.push({ kind: "text", key: `a${r.seq}`, text: r.view.text });
      for (const c of r.view.calls ?? []) inputs.set(c.id, c.input);
      if (r.view.stop === "refusal")
        out.push({ kind: "note", key: `r${r.seq}`, text: "The model declined this request.", tone: "bad" });
      if (r.view.stop === "max_tokens")
        out.push({
          kind: "note",
          key: `m${r.seq}`,
          text: "The answer was cut off at the length limit.",
          tone: "muted",
        });
    } else {
      out.push({
        kind: "tools",
        key: `t${r.seq}`,
        steps: r.view.results.map((x) => ({
          id: x.call_id,
          name: x.name,
          ok: x.ok,
          summary: x.summary,
          card: x.card,
          input: inputs.get(x.call_id),
        })),
      });
    }
  }
  return out;
}

const ROUTE_LABEL: Record<string, string> = {
  live: "Live",
  incidents: "Incidents",
  incident: "Incident",
  actions: "Approvals & bans",
  events: "Events",
  posture: "Posture",
  rules: "Rules",
  system: "System",
  ip: "Address",
};

/** The structured context for the page the operator is on. */
export function usePageContext(): PageContext {
  const path = useRouterState({ select: (s) => s.location.pathname });
  return useMemo(() => {
    const [, a, b] = path.split("/");
    if (a === "incidents" && b) return { route: "incident", entity_id: decodeURIComponent(b) };
    if (a === "ips" && b) return { route: "ip", entity_id: decodeURIComponent(b) };
    if (a && a in ROUTE_LABEL) return { route: a };
    return { route: "live" };
  }, [path]);
}

const STARTERS: Record<string, string[]> = {
  live: [
    "What happened in the last 24 hours?",
    "Is anything attacking us right now?",
    "Which sources should I worry about?",
  ],
  incident: [
    "What happened in this incident?",
    "Is this a real attack or noise?",
    "Should this address be blocked?",
  ],
  ip: ["What has this address been doing?", "Why was this address blocked, or not blocked?"],
  actions: ["Which pending proposals should I approve?", "Why was the most recent proposal denied?"],
  posture: ["Which findings should I fix first, and how?", "What changed since the previous audit?"],
  rules: ["Which rules never fire, and why?", "Explain how ssh-bruteforce decides to fire."],
  events: ["Summarise the failed logins from the last day.", "Any unusual web requests recently?"],
  incidents: ["Summarise the open incidents.", "Which incidents look most serious?"],
  system: ["Explain the current policy in plain terms.", "Why would a ban need approval here?"],
};

export interface ChatController {
  open: boolean;
  toggle: () => void;
  ask: AskFn;
  panel: ReactNode;
  enabled: boolean;
}

const LS_KEY = "warden.chat.conversation";

/** Owns chat state so the panel and "Ask about this" buttons share one conversation. */
export function useChat(): ChatController {
  const qc = useQueryClient();
  const info = useQuery({ queryKey: ["chat-info"], queryFn: chatApi.info, staleTime: 60_000 });
  const [open, setOpen] = useState(false);
  const [convId, setConvId] = useState<string | undefined>(() => {
    try {
      return localStorage.getItem(LS_KEY) ?? undefined;
    } catch {
      return undefined;
    }
  });
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [busy, setBusy] = useState(false);
  const [thinking, setThinking] = useState("");
  const abort = useRef<AbortController | undefined>(undefined);
  const page = usePageContext();
  const enabled = info.data?.enabled === true;

  const remember = useCallback((id: string | undefined) => {
    setConvId(id);
    try {
      if (id) localStorage.setItem(LS_KEY, id);
      else localStorage.removeItem(LS_KEY);
    } catch {
      // storage unavailable: the conversation just is not remembered
    }
  }, []);

  // Load the remembered conversation when the panel first opens.
  const loaded = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (!open || !enabled || !convId || loaded.current === convId || busy) return;
    loaded.current = convId;
    chatApi
      .get(convId)
      .then((d) => setBlocks(blocksFromRows(d.messages)))
      .catch((e) => {
        if (e instanceof ApiError && e.status === 404) remember(undefined);
      });
  }, [open, enabled, convId, busy, remember]);

  const send = useCallback(
    async (text: string, ctx: PageContext | undefined) => {
      if (busy || !text.trim()) return;
      setBusy(true);
      setThinking("");
      const stamp = Date.now();
      setBlocks((b) => [...b, { kind: "user", key: `lu${stamp}`, text, context: ctx }]);
      const ac = new AbortController();
      abort.current = ac;
      try {
        let id = convId;
        if (!id) {
          id = (await chatApi.create()).id;
          loaded.current = id;
          remember(id);
        }
        let n = 0;
        const onEvent = (ev: ChatEvent) => {
          n++;
          if (ev.type === "thinking") {
            setThinking((t) => (t + ev.text).slice(-160));
            return;
          }
          setBlocks((cur) => {
            const last = cur[cur.length - 1];
            switch (ev.type) {
              case "text":
                if (last?.kind === "text" && last.key.startsWith("l"))
                  return [...cur.slice(0, -1), { ...last, text: last.text + ev.text }];
                return [...cur, { kind: "text", key: `lt${stamp}-${n}`, text: ev.text }];
              case "tool_start": {
                const step: Step = { id: ev.id, name: ev.name, input: ev.input };
                if (last?.kind === "tools" && last.key.startsWith("l"))
                  return [...cur.slice(0, -1), { ...last, steps: [...last.steps, step] }];
                return [...cur, { kind: "tools", key: `ls${stamp}-${n}`, steps: [step] }];
              }
              case "tool_end":
                return cur.map((b) =>
                  b.kind === "tools"
                    ? {
                        ...b,
                        steps: b.steps.map((s) =>
                          s.id === ev.id ? { ...s, ok: ev.ok, summary: ev.summary, card: ev.card } : s,
                        ),
                      }
                    : b,
                );
              case "done":
                if (ev.stop === "turn_limit")
                  return [
                    ...cur,
                    {
                      kind: "note",
                      key: `ln${stamp}`,
                      text: "Stopped: this request reached the step limit.",
                      tone: "muted",
                    },
                  ];
                if (ev.stop === "cancelled")
                  return [...cur, { kind: "note", key: `ln${stamp}`, text: "Stopped.", tone: "muted" }];
                if (ev.stop === "refusal")
                  return [
                    ...cur,
                    {
                      kind: "note",
                      key: `ln${stamp}`,
                      text: "The model declined this request.",
                      tone: "bad",
                    },
                  ];
                return cur;
              case "error":
                return [...cur, { kind: "note", key: `le${stamp}-${n}`, text: ev.message, tone: "bad" }];
              default:
                return cur;
            }
          });
          if (ev.type === "tool_end" && ev.card) {
            for (const k of ["actions", "action", "status", "drafts", "watches"])
              qc.invalidateQueries({ queryKey: [k] });
          }
        };
        await sendMessage(id, text, ctx, onEvent, ac.signal);
      } catch (e) {
        const stopped = e instanceof DOMException && e.name === "AbortError";
        setBlocks((cur) => [
          ...cur,
          stopped
            ? { kind: "note", key: `lx${stamp}`, text: "Stopped.", tone: "muted" }
            : {
                kind: "note",
                key: `lx${stamp}`,
                text: e instanceof Error ? e.message : "The request failed.",
                tone: "bad",
              },
        ]);
      } finally {
        setBusy(false);
        setThinking("");
        abort.current = undefined;
        qc.invalidateQueries({ queryKey: ["chat-info"] });
      }
    },
    [busy, convId, qc, remember],
  );

  // Stop asks the server to cancel, so the model call ends too; if that
  // request fails, dropping the connection has the same effect.
  const stop = useCallback(() => {
    if (!convId) {
      abort.current?.abort();
      return;
    }
    chatApi.cancel(convId).catch(() => abort.current?.abort());
  }, [convId]);

  const reset = useCallback(() => {
    abort.current?.abort();
    loaded.current = undefined;
    remember(undefined);
    setBlocks([]);
  }, [remember]);

  const discard = useCallback(() => {
    const id = convId;
    reset();
    if (id) chatApi.remove(id).catch(() => {});
  }, [convId, reset]);

  const ask = useCallback<AskFn>(
    (ctx, prompt) => {
      setOpen(true);
      void send(prompt, ctx);
    },
    [send],
  );

  const toggle = useCallback(() => setOpen((v) => !v), []);

  const panel = (
    <ChatPanel
      blocks={blocks}
      busy={busy}
      thinking={thinking}
      page={page}
      provider={info.data?.provider}
      onSend={(t) => send(t, page)}
      onStop={stop}
      onNew={reset}
      onDiscard={discard}
      onClose={() => setOpen(false)}
    />
  );
  return { open: open && enabled, toggle, ask, panel, enabled };
}

function ChatPanel({
  blocks,
  busy,
  thinking,
  page,
  provider,
  onSend,
  onStop,
  onNew,
  onDiscard,
  onClose,
}: {
  blocks: Block[];
  busy: boolean;
  thinking: string;
  page: PageContext;
  provider?: string;
  onSend: (text: string) => void;
  onStop: () => void;
  onNew: () => void;
  onDiscard: () => void;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState("");
  const scroller = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const stick = useRef(true);

  // biome-ignore lint/correctness/useExhaustiveDependencies: scroll whenever content changes
  useEffect(() => {
    const el = scroller.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [blocks, thinking]);
  useEffect(() => input.current?.focus(), []);

  const submit = (e?: FormEvent) => {
    e?.preventDefault();
    const text = draft.trim();
    if (!text || busy) return;
    setDraft("");
    stick.current = true;
    onSend(text);
  };
  const where = `${ROUTE_LABEL[page.route] ?? page.route}${page.entity_id ? ` ${page.entity_id}` : ""}`;

  return (
    <aside
      className="flex w-[27rem] shrink-0 flex-col border-l border-border bg-card"
      aria-label="Ask warden"
    >
      <header className="flex h-9 shrink-0 items-center gap-1 border-b border-border px-3">
        <h2 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Ask warden</h2>
        {provider && <span className="mono ml-1 truncate text-[10px] text-faint">{provider}</span>}
        <span className="ml-auto" />
        <Button
          size="sm"
          variant="ghost"
          onClick={onNew}
          title="New conversation"
          aria-label="New conversation"
        >
          <MessageSquarePlus className="size-3.5" />
        </Button>
        <Button
          size="sm"
          variant="ghost"
          onClick={onDiscard}
          disabled={blocks.length === 0}
          title="Delete this conversation"
          aria-label="Delete this conversation"
        >
          <Trash2 className="size-3.5" />
        </Button>
        <Button size="sm" variant="ghost" onClick={onClose} title="Close" aria-label="Close chat">
          <X className="size-3.5" />
        </Button>
      </header>

      <div
        ref={scroller}
        className="min-h-0 flex-1 space-y-3 overflow-auto p-3"
        onScroll={(e) => {
          const el = e.currentTarget;
          stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
      >
        {blocks.length === 0 && (
          <div className="space-y-3 pt-2">
            <p className="text-muted-foreground">
              Ask about what warden has seen. The assistant can read events, incidents, bans, findings and
              rules. It can propose a block, which waits for your approval; it cannot change anything on its
              own.
            </p>
            <div className="space-y-1.5">
              {(STARTERS[page.route] ?? STARTERS.live!).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => onSend(s)}
                  className="block w-full cursor-pointer rounded-md border border-border bg-muted/50 px-2.5 py-1.5 text-left text-foreground hover:border-input hover:bg-muted"
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
        )}
        {blocks.map((b) => (
          <BlockView key={b.key} block={b} />
        ))}
        {busy && (
          <div className="flex items-center gap-2 text-[12px] text-muted-foreground" role="status">
            <Loader2 className="size-3.5 shrink-0 animate-spin" />
            <span className="truncate">{thinking || "Working…"}</span>
          </div>
        )}
      </div>

      <form onSubmit={submit} className="shrink-0 border-t border-border p-2">
        <div className="mb-1.5 flex items-center gap-1.5 text-[11px] text-faint">
          <span
            className="rounded border border-border px-1.5 py-px text-muted-foreground"
            title="Sent with your message so the assistant knows what you are looking at"
          >
            {where}
          </span>
          <span className="ml-auto flex items-center gap-1">
            <Kbd>↵</Kbd> send <Kbd>⇧↵</Kbd> newline
          </span>
        </div>
        <div className="flex items-end gap-2">
          <Textarea
            ref={input}
            aria-label="Message"
            rows={Math.min(6, Math.max(1, draft.split("\n").length))}
            value={draft}
            maxLength={8000}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault();
                submit();
              }
            }}
            placeholder="Ask what is happening…"
            className="min-h-8 flex-1 resize-none bg-background px-2 py-1.5 text-[13px] shadow-none md:text-[13px] dark:bg-background"
          />
          {busy ? (
            <Button onClick={onStop} aria-label="Stop">
              <Square className="size-3.5" /> Stop
            </Button>
          ) : (
            <Button type="submit" variant="primary" disabled={!draft.trim()} aria-label="Send">
              <Send className="size-3.5" />
            </Button>
          )}
        </div>
      </form>
    </aside>
  );
}

function BlockView({ block }: { block: Block }) {
  switch (block.kind) {
    case "user":
      return (
        <div className="ml-6 rounded-lg border border-border bg-muted px-3 py-2">
          <div className="break-words whitespace-pre-wrap">{block.text}</div>
          {block.context && (
            <div className="mt-1 text-[10px] text-faint">
              on {ROUTE_LABEL[block.context.route] ?? block.context.route} {block.context.entity_id}
            </div>
          )}
        </div>
      );
    case "text":
      return <Answer text={block.text} />;
    case "tools":
      return <Steps steps={block.steps} />;
    case "note":
      return (
        <div
          role={block.tone === "bad" ? "alert" : "status"}
          className={cn("text-[12px]", block.tone === "bad" ? "text-destructive" : "text-faint")}
        >
          {block.text}
        </div>
      );
  }
}

const IP_RE = /^(?:\d{1,3}\.){3}\d{1,3}$|^(?=.*:)[0-9a-fA-F:]{3,39}$/;
const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;

/**
 * The model's answer. It is model-written text that may echo attacker-supplied
 * strings, so it is rendered as Markdown with no raw HTML, no images, and no
 * live links; only addresses and incident ids become (internal) links.
 */
function Answer({ text }: { text: string }) {
  return (
    <div className="chat-answer break-words" data-testid="chat-answer">
      <Markdown
        skipHtml
        components={{
          a: ({ children, href }) => (
            <span>
              {children}
              {href && <span className="mono text-[11px] text-faint"> ({href})</span>}
            </span>
          ),
          img: ({ alt }) => <span className="text-faint">[image: {alt}]</span>,
          code: ({ children }) => {
            const s = String(children).trim();
            if (IP_RE.test(s)) return <IpChip addr={s} className="bg-muted" />;
            if (ULID_RE.test(s)) {
              return (
                <Link
                  to="/incidents/$id"
                  params={{ id: s }}
                  className="mono rounded bg-muted px-1 text-[11px] text-primary hover:underline"
                >
                  {s}
                </Link>
              );
            }
            return <code className="rounded bg-muted px-1 text-[12px]">{children}</code>;
          },
          pre: ({ children }) => (
            <pre className="my-2 overflow-auto rounded-md border border-border bg-background p-2 text-[11.5px] [&_code]:bg-transparent [&_code]:p-0">
              {children}
            </pre>
          ),
          p: ({ children }) => <p className="my-1.5 first:mt-0 last:mb-0">{children}</p>,
          ul: ({ children }) => <ul className="my-1.5 list-disc space-y-0.5 pl-5">{children}</ul>,
          ol: ({ children }) => <ol className="my-1.5 list-decimal space-y-0.5 pl-5">{children}</ol>,
          h1: ({ children }) => <h3 className="mt-3 mb-1 font-semibold">{children}</h3>,
          h2: ({ children }) => <h3 className="mt-3 mb-1 font-semibold">{children}</h3>,
          h3: ({ children }) => <h3 className="mt-3 mb-1 font-semibold">{children}</h3>,
          table: ({ children }) => (
            <table className="my-2 w-full border-collapse text-[12px] [&_td]:border [&_td]:border-border [&_td]:px-1.5 [&_td]:py-0.5 [&_th]:border [&_th]:border-border [&_th]:px-1.5 [&_th]:py-0.5 [&_th]:text-left">
              {children}
            </table>
          ),
        }}
      >
        {text}
      </Markdown>
    </div>
  );
}

const TOOL_LABEL: Record<string, string> = {
  status: "Checked status",
  query_events: "Searched events",
  event_stats: "Aggregated events",
  list_incidents: "Listed incidents",
  get_incident: "Read incident",
  list_actions: "Listed actions",
  active_bans: "Checked active bans",
  audit_findings: "Read audit findings",
  list_rules: "Read rules",
  get_policy: "Read policy",
  propose_block: "Proposed a block",
  draft_rule: "Drafted a rule",
  create_watch: "Created a watch",
};

function Steps({ steps }: { steps: Step[] }) {
  const [open, setOpen] = useState<string>();
  return (
    <div className="space-y-1.5">
      <ul className="rounded-md border border-border/70 text-[12px]">
        {steps.map((s) => {
          const isOpen = open === s.id;
          const hasInput = s.input !== undefined && JSON.stringify(s.input) !== "{}";
          return (
            <li key={s.id} className="border-b border-border/50 last:border-0">
              <button
                type="button"
                disabled={!hasInput}
                onClick={() => setOpen(isOpen ? undefined : s.id)}
                aria-expanded={isOpen}
                className={cn(
                  "flex w-full items-center gap-1.5 px-2 py-1 text-left",
                  hasInput && "cursor-pointer hover:bg-muted/60",
                )}
              >
                {s.ok === undefined ? (
                  <Loader2 className="size-3 shrink-0 animate-spin text-muted-foreground" />
                ) : s.ok ? (
                  <Check className="size-3 shrink-0 text-ok" />
                ) : (
                  <CircleAlert className="size-3 shrink-0 text-destructive" />
                )}
                <span className="shrink-0 text-muted-foreground">{TOOL_LABEL[s.name] ?? s.name}</span>
                <span
                  className={cn(
                    "min-w-0 flex-1 truncate",
                    s.ok === false ? "text-destructive" : "text-faint",
                  )}
                >
                  {s.summary}
                </span>
                {hasInput && (
                  <ChevronRight
                    className={cn("size-3 shrink-0 text-faint transition-transform", isOpen && "rotate-90")}
                  />
                )}
              </button>
              {isOpen && (
                <pre className="mono overflow-auto border-t border-border/50 bg-background px-2 py-1 text-[11px] text-muted-foreground">
                  {JSON.stringify(s.input, null, 1)}
                </pre>
              )}
            </li>
          );
        })}
      </ul>
      {steps.map((s) => s.card && <CardView key={`c${s.id}`} card={s.card} />)}
    </div>
  );
}

/** A record the assistant created, loaded from the server by id. */
function CardView({ card }: { card: Card }) {
  if (card.type === "action") return <ActionById id={card.id} />;
  if (card.type === "rule_draft") return <DraftById id={card.id} />;
  return <WatchById id={card.id} />;
}

function ActionById({ id }: { id: string }) {
  const q = useAction(id);
  if (q.error)
    return <div className="text-[12px] text-destructive">Could not load the proposal: {q.error.message}</div>;
  if (!q.data) return <div className="h-20 animate-pulse rounded-lg bg-muted/50" />;
  return <ActionCard action={q.data} compact />;
}
