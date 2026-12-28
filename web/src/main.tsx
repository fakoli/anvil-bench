import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/shell.css";
import { App } from "./App";

const rootEl = document.getElementById("root");
if (rootEl) {
  const chatOnly = import.meta.env.MODE === "chat-only";
  let dark = false;
  if (chatOnly) {
    try { dark = localStorage.getItem("theme") === "dark"; } catch { /* Optional preference. */ }
  }
  createRoot(rootEl).render(
    <StrictMode>
      <App chatOnly={chatOnly} initialTheme={dark ? "dark" : "light"} />
    </StrictMode>
  );
}
