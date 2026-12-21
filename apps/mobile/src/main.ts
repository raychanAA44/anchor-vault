import { mount } from "svelte";
import "./mobile/styles/tokens.css";
import "./mobile/styles/motion.css";
import App from "./App.svelte";

const target = document.getElementById("app");
if (!target) {
  throw new Error("Missing #app mount point");
}

mount(App, { target });
