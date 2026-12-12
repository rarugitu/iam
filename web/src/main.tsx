import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { lang } from "./i18n";
import "./styles.css";

// The page language, before the first render (LANG §5.6, WCAG 3.1.1).
document.documentElement.lang = lang;

// The service worker shows iam's offline page when a page can't load
// (NAV §5.10). Where it can't register, such as in a private window, the
// pages work without it.
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {});
}

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
