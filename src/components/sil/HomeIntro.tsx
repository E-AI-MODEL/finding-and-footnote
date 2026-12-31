import { useEffect, useRef } from "react";
import { Play } from "lucide-react";
import landscapeIntro from "@/assets/sil-intro-landscape.asset.json";
import portraitIntro from "@/assets/sil-intro-portrait.asset.json";

/** The existing film opens the homepage and can be skipped or replayed. */
export function HomeIntro() {
  const panel = useRef<HTMLDialogElement>(null);
  const player = useRef<HTMLVideoElement>(null);

  useEffect(() => {
    const dialog = panel.current;
    const video = player.current;
    if (!dialog || !video) return;
    dialog.showModal();
    video.src = window.matchMedia("(max-width: 640px) and (orientation: portrait)").matches
      ? portraitIntro.url
      : landscapeIntro.url;
    video.play().catch(() => dialog.close());
    return () => { video.pause(); dialog.close(); };
  }, []);

  function open() {
    const video = player.current;
    if (!video) return;
    panel.current?.showModal();
    video.src = window.matchMedia("(max-width: 640px) and (orientation: portrait)").matches
      ? portraitIntro.url
      : landscapeIntro.url;
    video.play().catch(close);
  }
  function close() {
    player.current?.pause();
    panel.current?.close();
  }

  return (
    <>
      <button type="button" onClick={open} className="inline-flex min-h-11 cursor-pointer items-center gap-1.5 text-sm font-medium underline underline-offset-4">
        <Play size={14} className="text-[var(--dossier-red)]" aria-hidden="true" /> Watch the intro
      </button>
      <dialog ref={panel} className="sil-home-film" aria-label="Project SIL introduction" aria-describedby="sil-film-summary" onClose={() => player.current?.pause()}>
        <video ref={player} muted playsInline preload="none" aria-hidden="true" onEnded={close} />
        <p className="sr-only" id="sil-film-summary">
          Security Information Loss. Follow the chain from a security researcher through publisher
          advisories, CVE, NVD, CISA, OSV, GitHub, Grype and Nuclei. Project SIL finds changed and
          missing details through Discovery, Nuggets, Signal Trace and Agent Trace. By EAI.
        </p>
        <button type="button" className="sil-home-film-skip" onClick={close}>Skip intro</button>
      </dialog>
    </>
  );
}
