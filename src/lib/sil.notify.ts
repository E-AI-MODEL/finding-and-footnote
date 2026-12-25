// A notification of the browser itself. Phones only show one through a service worker, so there is a very small one (public/sw.js)
// that does nothing else. It is only registered once the visitor switches notifications on.
import type { Message } from "./sil.remember";

export type NotifyState = "ready" | "ask" | "blocked" | "home-screen" | "none";

export function notifyState(): NotifyState {
  if (typeof window === "undefined") return "none";
  if (!("Notification" in window) || !("serviceWorker" in navigator)) {
    // An iPhone or iPad offers them only to a site that stands on the Home Screen.
    return /iPhone|iPad/.test(navigator.userAgent) || (navigator.userAgent.includes("Macintosh") && navigator.maxTouchPoints > 1) ? "home-screen" : "none";
  }
  return Notification.permission === "granted" ? "ready" : Notification.permission === "denied" ? "blocked" : "ask";
}

/** Call from a tap: a browser only asks its question then. */
export async function allowNotifications(): Promise<NotifyState> {
  const state = notifyState();
  if (state !== "ready" && state !== "ask") return state;
  if (state === "ask" && (await Notification.requestPermission()) !== "granted") return notifyState();
  await navigator.serviceWorker.register("/sw.js");
  return "ready";
}

export async function notify(message: Message): Promise<boolean> {
  if (notifyState() !== "ready") return false;
  await navigator.serviceWorker.register("/sw.js");
  const worker = await navigator.serviceWorker.ready;
  await worker.showNotification(message.title, { body: message.body, tag: "sil-news", icon: "/icon-192.png" });
  return true;
}
