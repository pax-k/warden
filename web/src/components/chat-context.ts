import { createContext, useContext } from "react";

/** What the user is looking at; sent with a chat message as structured context. */
export interface PageContext {
  route: string;
  entity_id?: string;
}

/** Opens the chat panel with a question about an entity. Undefined when chat is off. */
export type AskFn = (ctx: PageContext, prompt: string) => void;

export const AskContext = createContext<AskFn | undefined>(undefined);
export const useAsk = () => useContext(AskContext);
