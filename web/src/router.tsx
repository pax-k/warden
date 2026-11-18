import { createRootRoute, createRoute, createRouter } from "@tanstack/react-router";
import { RootLayout } from "./App";
import type { Severity } from "./api/types";
import { Actions } from "./pages/Actions";
import { type EventSearch, Events } from "./pages/Events";
import { IncidentDetail, type IncidentSearch, Incidents } from "./pages/Incidents";
import { Ip } from "./pages/Ip";
import { Live } from "./pages/Live";
import { Posture } from "./pages/Posture";
import { Rules } from "./pages/Rules";
import { System } from "./pages/System";

const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);

const rootRoute = createRootRoute({ component: RootLayout });

const liveRoute = createRoute({ getParentRoute: () => rootRoute, path: "/", component: Live });

const incidentsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/incidents",
  validateSearch: (s: Record<string, unknown>): IncidentSearch => ({
    state: str(s.state),
    min_severity: str(s.min_severity) as Severity | undefined,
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

const actionsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/actions", component: Actions });

const eventsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/events",
  validateSearch: (s: Record<string, unknown>): EventSearch => ({
    q: str(s.q),
    src_ip: str(s.src_ip),
    user: str(s.user),
    kind: str(s.kind),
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
  component: () => <Rules />,
});
const systemRoute = createRoute({ getParentRoute: () => rootRoute, path: "/system", component: System });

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
  incidentsRoute,
  incidentRoute,
  actionsRoute,
  eventsRoute,
  postureRoute,
  rulesRoute,
  systemRoute,
  ipRoute,
]);

export const router = createRouter({ routeTree, defaultPreload: "intent" });

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
