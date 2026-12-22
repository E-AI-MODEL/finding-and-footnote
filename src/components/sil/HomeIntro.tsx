import { useEffect, useRef } from "react";

const SEEN = "sil-home-intro-v1";
let playedInThisTab = false;

export function HomeIntro() {
  const panel = useRef<HTMLDialogElement>(null);
  const player = useRef<HTMLVideoElement>(null);

  useEffect(() => {
    const dialog = panel.current;
    const video = player.current;
    if (!dialog || !video || !dialog.showModal || playedInThisTab || window.location.hash) return;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (motion.matches) return;
    try {
      if (sessionStorage.getItem(SEEN)) return;
    } catch {
      // The in-memory flag still covers routes within this tab.
    }
    const follow = dialog.querySelector<HTMLButtonElement>(".sil-home-film-follow");
    const skip = dialog.querySelector<HTMLButtonElement>(".sil-home-film-skip");
    let started = false;
    let closed = false;
    let fade: number | undefined;
    let previousFocus: HTMLElement | null = null;
    const startup = window.setTimeout(() => close(false), 3500);
    const deadline = window.setTimeout(() => close(false), 17000);

    function close(restoreFocus: boolean) {
      if (closed) return;
      closed = true;
      window.clearTimeout(startup);
      window.clearTimeout(deadline);
      window.clearTimeout(fade);
      video?.pause();
      if (dialog?.open) dialog.close();
      if (restoreFocus && document.activeElement === document.body) {
        const target = previousFocus ?? document.getElementById("sil-title");
        if (target) {
          if (target.id === "sil-title") target.tabIndex = -1;
          target.focus({ preventScroll: true });
        }
      }
    }

    function onPlaying() {
      if (started || closed) return;
      window.clearTimeout(startup);
      try {
        previousFocus = document.activeElement instanceof HTMLElement && document.activeElement !== document.body
          ? document.activeElement : null;
        dialog?.showModal();
        started = true;
        playedInThisTab = true;
        try { sessionStorage.setItem(SEEN, "1"); } catch { /* optional storage */ }
      } catch {
        close(false);
      }
    }

    function onEnded() {
      if (!dialog?.open) return;
      dialog.dataset["leaving"] = "true";
      fade = window.setTimeout(() => close(true), 360);
    }

    function onCancel(event: Event) {
      event.preventDefault();
      close(true);
    }

    function onMotion() {
      if (motion.matches) close(true);
    }

    const onError = () => close(true);
    function onTime() {
      if (!follow || !video || !dialog) return;
      const active = video.currentTime >= 3.68 && video.currentTime < 5;
      if (!active && document.activeElement === follow) skip?.focus();
      follow.hidden = !active;
    }

    function onFollow() {
      if (video && Number.isFinite(video.duration) && video.duration > 5.1) video.currentTime = 5.1;
    }
    const onSkip = () => close(true);
    skip?.addEventListener("click", onSkip);
    follow?.addEventListener("click", onFollow);
    video.addEventListener("timeupdate", onTime);
    dialog.addEventListener("cancel", onCancel);
    video.addEventListener("playing", onPlaying);
    video.addEventListener("ended", onEnded);
    video.addEventListener("error", onError);
    motion.addEventListener("change", onMotion);

    video.muted = true;
    video.src = window.matchMedia("(max-width: 640px) and (orientation: portrait)").matches
      ? "/intro/project-sil-portrait.mp4"
      : "/intro/project-sil.mp4";
    video.play().catch(onError);

    return () => {
      close(false);
      skip?.removeEventListener("click", onSkip);
      follow?.removeEventListener("click", onFollow);
      video.removeEventListener("timeupdate", onTime);
      dialog.removeEventListener("cancel", onCancel);
      video.removeEventListener("playing", onPlaying);
      video.removeEventListener("ended", onEnded);
      video.removeEventListener("error", onError);
      motion.removeEventListener("change", onMotion);
      video.removeAttribute("src");
      video.load();
    };
  }, []);

  return (
    <dialog ref={panel} className="sil-home-film" aria-label="Project SIL introduction" aria-describedby="sil-film-summary">
      <video ref={player} muted playsInline preload="none" aria-hidden="true" />
      <p className="sr-only" id="sil-film-summary">
        Security Information Loss. Follow the chain from the first report of a vulnerability
        through advisories, databases, scanners and news coverage to the public. By EAI.
      </p>
      <button type="button" className="sil-home-film-skip">Skip intro</button>
      <button type="button" className="sil-home-film-follow" hidden><span className="sr-only">Follow the chain</span></button>
    </dialog>
  );
}
