import { createContext, useContext } from "react";

import type { PageContext } from "../api/gen/chat";

/** What the user is looking at; sent with a chat message as structured context. */
export type { PageContext };

/** Opens the chat panel with a question about an entity. Undefined when chat is off. */
export type AskFn = (ctx: PageContext, prompt: string) => void;

export const AskContext = createContext<AskFn | undefined>(undefined);
export const useAsk = () => useContext(AskContext);
