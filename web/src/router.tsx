import { createRootRoute, createRoute, createRouter } from "@tanstack/react-router";
import { RootLayout } from "./App";
import { useAgent } from "./api/queries";
import type { Severity } from "./api/types";
import { Actions } from "./pages/Actions";
import { Agent } from "./pages/Agent";
import { Decisions } from "./pages/Decisions";
import { type EventSearch, Events } from "./pages/Events";
import { Inbox } from "./pages/Inbox";
import { IncidentDetail, type IncidentSearch, Incidents } from "./pages/Incidents";
import { Intel } from "./pages/Intel";
import { Ip } from "./pages/Ip";
import { Live } from "./pages/Live";
import { Posture } from "./pages/Posture";
import { Rules } from "./pages/Rules";
import { System } from "./pages/System";

const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);

const rootRoute = createRootRoute({ component: RootLayout });

/** The home page is the agent's inbox while the agent runs, else Live. */
function Home() {
  const agent = useAgent();
  return agent.data?.configured && agent.data.level === "proactive" ? <Inbox /> : <Live />;
}

const liveRoute = createRoute({ getParentRoute: () => rootRoute, path: "/", component: Home });
const liveOnlyRoute = createRoute({ getParentRoute: () => rootRoute, path: "/live", component: Live });
const inboxRoute = createRoute({ getParentRoute: () => rootRoute, path: "/inbox", component: Inbox });
const agentRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/agent",
  validateSearch: (s: Record<string, unknown>): { run?: string } => ({ run: str(s.run) }),
  component: function AgentPage() {
    const { run } = agentRoute.useSearch();
    const navigate = agentRoute.useNavigate();
    return <Agent run={run} onRun={(id) => navigate({ search: { run: id } })} />;
  },
});

const incidentsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/incidents",
  validateSearch: (s: Record<string, unknown>): IncidentSearch => ({
    state: str(s.state),
    min_severity: str(s.min_severity) as Severity | undefined,
    container: str(s.container),
  }),
  component: function IncidentsPage() {
    return <Incidents search={incidentsRoute.useSearch()} />;
  },
});

const incidentRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/incidents/$id",
  component: function IncidentPage() {
    const { id } = incidentRoute.useParams();
    return <IncidentDetail key={id} id={id} />;
  },
});

const decisionsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/decisions",
  component: Decisions,
});

const actionsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/actions", component: Actions });

const eventsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/events",
  validateSearch: (s: Record<string, unknown>): EventSearch => ({
    q: str(s.q),
    src_ip: str(s.src_ip),
    user: str(s.user),
    kind: str(s.kind),
    container: str(s.container),
    since: str(s.since),
  }),
  component: function EventsPage() {
    return <Events search={eventsRoute.useSearch()} />;
  },
});

const postureRoute = createRoute({ getParentRoute: () => rootRoute, path: "/posture", component: Posture });
const rulesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/rules",
  component: Rules,
});
const systemRoute = createRoute({ getParentRoute: () => rootRoute, path: "/system", component: System });
const intelRoute = createRoute({ getParentRoute: () => rootRoute, path: "/intel", component: Intel });

const ipRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/ips/$addr",
  component: function IpPage() {
    const { addr } = ipRoute.useParams();
    return <Ip key={addr} addr={addr} />;
  },
});

const routeTree = rootRoute.addChildren([
  liveRoute,
  liveOnlyRoute,
  inboxRoute,
  agentRoute,
  incidentsRoute,
  incidentRoute,
  actionsRoute,
  decisionsRoute,
  eventsRoute,
  postureRoute,
  rulesRoute,
  systemRoute,
  intelRoute,
  ipRoute,
]);

export const router = createRouter({ routeTree, defaultPreload: "intent" });

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
