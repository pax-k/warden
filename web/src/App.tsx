import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { api, type Session, setUnauthorizedHandler } from "./api/client";
import { StreamProvider } from "./api/stream";
import { useChat } from "./components/Chat";
import { AskContext } from "./components/chat-context";
import { Spinner } from "./components/kit";
import { Shell } from "./components/Shell";
import { FleetShell } from "./pages/Fleet";
import { Login } from "./pages/Login";

/** Root layout: decides between the login screen and the app shell. */
export function RootLayout() {
  const qc = useQueryClient();
  const session = useQuery({
    queryKey: ["session"],
    queryFn: api.session,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });

  useEffect(() => {
    setUnauthorizedHandler(() =>
      qc.setQueryData<Session>(["session"], (old) => ({ ui: true, ...old, authenticated: false })),
    );
  }, [qc]);

  if (session.isLoading) return <Spinner label="Connecting" />;
  if (!session.data?.authenticated) {
    return (
      <Login
        tokenEnv={session.data?.token_env}
        onDone={() => {
          qc.setQueryData<Session>(["session"], (old) => ({ ui: true, ...old, authenticated: true }));
          qc.invalidateQueries();
        }}
      />
    );
  }
  const out = () =>
    qc.setQueryData<Session>(["session"], (old) => ({ ui: true, ...old, authenticated: false }));
  // warden-hub: the fleet view only; no host pages, stream or chat (W3).
  if (session.data.mode === "hub") return <FleetShell onLogout={out} />;
  return (
    <StreamProvider>
      <Authed
        onLogout={() =>
          qc.setQueryData<Session>(["session"], (old) => ({ ui: true, ...old, authenticated: false }))
        }
      />
    </StreamProvider>
  );
}

function Authed({ onLogout }: { onLogout: () => void }) {
  const chat = useChat();
  return (
    <AskContext.Provider value={chat.enabled ? chat.ask : undefined}>
      <Shell onLogout={onLogout} chat={chat.enabled ? chat : undefined} />
    </AskContext.Provider>
  );
}
