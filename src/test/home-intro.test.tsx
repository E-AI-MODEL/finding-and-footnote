import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { HomeIntro } from "@/components/sil/HomeIntro";
import portraitIntro from "@/assets/sil-intro-portrait.asset.json";

afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it("opens the existing intro on entry and lets the visitor skip it", async () => {
  vi.stubGlobal("matchMedia", () => ({ matches: true }));
  vi.spyOn(HTMLMediaElement.prototype, "play").mockResolvedValue();
  vi.spyOn(HTMLMediaElement.prototype, "pause").mockImplementation(() => {});
  const show = vi.fn(function (this: HTMLDialogElement) { this.setAttribute("open", ""); });
  Object.defineProperty(HTMLDialogElement.prototype, "showModal", { configurable: true, value: show });
  Object.defineProperty(HTMLDialogElement.prototype, "close", { configurable: true, value: function (this: HTMLDialogElement) { this.removeAttribute("open"); } });
  const { container } = render(<HomeIntro />);
  await waitFor(() => expect(show).toHaveBeenCalledOnce());
  expect(container.querySelector("video")?.getAttribute("src")).toBe(portraitIntro.url);
  fireEvent.click(screen.getByRole("button", { name: "Skip intro" }));
  expect(container.querySelector("dialog")?.hasAttribute("open")).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Watch the intro" }));
  expect(container.querySelector("dialog")?.hasAttribute("open")).toBe(true);
});
