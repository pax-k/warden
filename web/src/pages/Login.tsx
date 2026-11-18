import { ShieldCheck } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Input } from "@/components/ui/input";
import { api } from "../api/client";
import { Button, inputClass } from "../components/kit";

export function Login({ onDone, tokenEnv }: { onDone: () => void; tokenEnv?: string }) {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await api.login(token);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full items-center justify-center p-6">
      <form
        onSubmit={submit}
        className="w-full max-w-sm rounded-2xl bg-card p-7 shadow-2xl shadow-black/40 ring-1 ring-white/5"
      >
        <div className="mb-4 flex items-center gap-2">
          <ShieldCheck className="size-6 text-primary" />
          <h1 className="text-lg font-semibold">warden</h1>
        </div>
        <label htmlFor="token" className="mb-1 block text-muted-foreground">
          Login token
        </label>
        <Input
          id="token"
          type="password"
          autoComplete="current-password"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          className={`${inputClass} w-full`}
        />
        <p className="mt-2 text-[12px] text-faint">
          The value of <code>{tokenEnv || "WARDEN_WEB_TOKEN"}</code> in the daemon's environment.
        </p>
        {error && (
          <div role="alert" className="mt-3 text-destructive">
            {error}
          </div>
        )}
        <Button type="submit" variant="primary" busy={busy} disabled={!token} className="mt-4 w-full">
          Sign in
        </Button>
      </form>
    </div>
  );
}
