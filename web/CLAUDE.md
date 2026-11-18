# web: the dashboard

React 19 and TypeScript, built with Vite. It uses TanStack Router, Query,
Table and Virtual, plus Tailwind 4, shadcn (Radix) components and Biome.
`make web` builds it into `../internal/web/dist`, and `make build-ui`
embeds that into the binary with `-tags ui`. Use pnpm, never npm or yarn;
the lockfile is `pnpm-lock.yaml`.

## Data from the daemon

- `src/api/gen/` is **generated** from Go structs (`../tygo.yaml`). Don't edit
  it. When a Go struct changes, run `make gen-types` from the repo root and
  commit the result. CI runs `make check-types` and fails if it's out of date.
- `src/api/types.ts` re-exports the generated types under the names the app
  uses. It also adds the few shapes that handlers build by hand. Durations
  are nanoseconds, times are RFC3339 strings, and severities are names.
- `src/api/client.ts` handles fetches (`/api/v1/...`, the token session, and
  `ApiError`). `src/api/queries.ts` holds the TanStack Query hooks, and
  `src/api/stream.tsx` handles the live update stream. Add a new endpoint
  there rather than calling `fetch` from a page.
- Replayed data lives in the past. For relative times, use `useNow()` from
  `queries.ts`, not `Date.now()`.
- The dashboard only displays data and asks for approval. Approving,
  rejecting and unbanning go through the control API and its policy checks;
  never fake them in the client.

## Layout

- `src/pages/`: one component per route. Routes are defined in `src/router.tsx`.
- `src/components/`: app components. `kit.tsx` holds the small shared pieces.
- `src/components/ui/`: shadcn components, excluded from Biome. Add them with
  the shadcn CLI (`components.json`) and leave them unedited.
- `src/lib/`: helpers and their Vitest tests (`*.test.ts`).
- `e2e/`: Playwright tests that run against `../bin/warden replay`.
- Imports use the `@/` alias for `src/`.

## Commands

Run these from `web/` unless noted:

- `pnpm lint` (Biome: 2-space indent, 110 columns), `pnpm format` to fix.
- `pnpm typecheck`, `pnpm test` (Vitest).
- `make web-check` from the root runs install, lint, typecheck and tests.
- `pnpm e2e` needs a binary with the UI embedded, so run `make build-ui`
  from the root first.
- To see it: `make dev` from the root (replayed data on
  http://127.0.0.1:9478, with the token printed). Or run `pnpm dev`
  (port 5173) with a daemon on 9478. Vite proxies `/api` to `WARDEN_API`
  or to 127.0.0.1:9478.
