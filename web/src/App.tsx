import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { api, setUnauthorizedHandler } from "./api/client";
import { StreamProvider } from "./api/stream";
import { useChat } from "./components/Chat";
import { AskContext } from "./components/chat-context";
import { Spinner } from "./components/kit";
import { Shell } from "./components/Shell";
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
    setUnauthorizedHandler(() => qc.setQueryData(["session"], { authenticated: false, ui: true }));
  }, [qc]);

  if (session.isLoading) return <Spinner label="Connecting" />;
  if (!session.data?.authenticated) {
    return (
      <Login
        onDone={() => {
          qc.setQueryData(["session"], { authenticated: true, ui: true });
          qc.invalidateQueries();
        }}
      />
    );
  }
  return (
    <StreamProvider>
      <Authed onLogout={() => qc.setQueryData(["session"], { authenticated: false, ui: true })} />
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
