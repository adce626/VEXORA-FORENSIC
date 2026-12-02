import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/app.css";
import { App } from "./App";
import { StoreProvider } from "./state/store";

const host = document.getElementById("root");
if (!host) throw new Error("root element missing");

createRoot(host).render(
  <StrictMode>
    <StoreProvider>
      <App />
    </StoreProvider>
  </StrictMode>,
);
