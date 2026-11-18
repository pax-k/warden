import { useState } from "react";
import { useCreateKey, useKeys, useRevokeKey } from "../api/queries";
import { Badge, Button, ErrorNote, Panel, Spinner, TimeAgo } from "./kit";

const SCOPES = [
  { id: "decisions:read", help: "proxy bouncers read active bans" },
  {
    id: "proposals:write",
    help: "SOAR proposes blocks (wait for approval unless a policy rule names the key)",
  },
  { id: "findings:write", help: "EDR / SIEM alerts become events" },
];

/** Integration keys (ADR 0008): scoped, revocable, separate from the login
 * token. No key can approve, unban, change config or rules. */
export function KeysPanel() {
  const q = useKeys();
  const create = useCreateKey();
  const revoke = useRevokeKey();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>([]);
  const [secret, setSecret] = useState<{ name: string; secret: string } | null>(null);
  return (
    <Panel title="Integration keys" bodyClassName="space-y-2 p-3 text-[12px]">
      {q.error && <ErrorNote error={q.error} />}
      {!q.data && !q.error && <Spinner />}
      {q.data?.length === 0 && (
        <p className="text-muted-foreground">No keys. Other systems use them on integrations.listen.</p>
      )}
      {q.data && q.data.length > 0 && (
        <table className="w-full">
          <tbody>
            {q.data.map((k) => (
              <tr key={k.name} className="border-b border-border/60 last:border-0">
                <td className="mono py-1 pr-2">{k.name}</td>
                <td className="py-1 pr-2">
                  {k.scopes.map((s) => (
                    <Badge key={s} className="mr-1">
                      {s}
                    </Badge>
                  ))}
                </td>
                <td className="py-1 pr-2 text-muted-foreground">
                  {k.last_used ? (
                    <>
                      used {k.uses}×, last <TimeAgo time={k.last_used} />
                    </>
                  ) : (
                    "never used"
                  )}
                </td>
                <td className="py-1 text-right">
                  {k.revoked ? (
                    <span className="text-faint">revoked</span>
                  ) : (
                    <Button
                      size="sm"
                      busy={revoke.isPending}
                      onClick={() =>
                        window.confirm(`Revoke ${k.name}? It stops working at once.`) && revoke.mutate(k.name)
                      }
                    >
                      Revoke
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {secret && (
        <div className="rounded border border-primary/50 p-2">
          <p>
            Key <span className="mono">{secret.name}</span>, shown once. Store it now:
          </p>
          <p className="mono mt-1 select-all break-all text-foreground">{secret.secret}</p>
          <Button size="sm" className="mt-1" onClick={() => setSecret(null)}>
            Done
          </Button>
        </div>
      )}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(ev) => {
          ev.preventDefault();
          create.mutate(
            { name, scopes },
            {
              onSuccess: (r) => {
                setSecret({ name: r.key.name, secret: r.secret });
                setName("");
                setScopes([]);
              },
            },
          );
        }}
      >
        <input
          aria-label="key name"
          className="mono h-7 w-40 rounded border border-border bg-transparent px-2"
          placeholder="name, e.g. nginx-bouncer"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        {SCOPES.map((s) => (
          <label key={s.id} className="flex items-center gap-1" title={s.help}>
            <input
              type="checkbox"
              aria-label={`scope ${s.id}`}
              checked={scopes.includes(s.id)}
              onChange={(e) =>
                setScopes(e.target.checked ? [...scopes, s.id] : scopes.filter((x) => x !== s.id))
              }
            />
            <span className="mono">{s.id}</span>
          </label>
        ))}
        <Button size="sm" type="submit" busy={create.isPending} disabled={!name || scopes.length === 0}>
          Create key
        </Button>
      </form>
      {create.error && <ErrorNote error={create.error} />}
    </Panel>
  );
}
