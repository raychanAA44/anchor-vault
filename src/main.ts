import "./app.css";
import { mount } from "svelte";
import App from "./App.svelte";
import QuickAccessApp from "./lib/components/quick-access/QuickAccessApp.svelte";

const isQuickAccessMode =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("mode") === "quick-access";

const target = document.getElementById("app");

if (target) {
  if (isQuickAccessMode) {
    document.documentElement.classList.add("av-qa-window");
    mount(QuickAccessApp, { target });
  } else {
    mount(App, { target });
  }
}
