import { createApp } from "vue";
import App from "./App.vue";
import "./style.css";

// Synchronously hydrate saved theme & sidebar preferences before first paint
// (keeps strict CSP compliance with zero inline scripts).
try {
  const mode = localStorage.getItem("nui-theme-mode");
  const sysDark =
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-color-scheme: dark)").matches;
  const dark = mode === "dark" ? true : mode === "light" ? false : !!sysDark;
  document.documentElement.setAttribute("data-darkmode", String(dark));
  if (localStorage.getItem("nui-sidebar") === "collapsed") {
    document.documentElement.setAttribute("data-sidebar", "collapsed");
  }
} catch {}

createApp(App).mount("#app");
