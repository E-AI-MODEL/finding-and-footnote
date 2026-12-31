import { useRef } from "react";
import { Play } from "lucide-react";

/** The intro film, for whoever asks for it. It never stands between a visitor and the page. */
export function HomeIntro() {
  const panel = useRef<HTMLDialogElement>(null);
  const player = useRef<HTMLVideoElement>(null);

  function open() {
    const video = player.current;
    if (!video) return;
    panel.current?.showModal();
    video.src = window.matchMedia("(max-width: 640px) and (orientation: portrait)").matches
      ? "/intro/project-sil-portrait.mp4"
      : "/intro/project-sil.mp4";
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
          Security Information Loss. Follow the chain from the first report of a vulnerability
          through advisories, databases, scanners and news coverage to the public. By EAI.
        </p>
        <button type="button" className="sil-home-film-skip" onClick={close}>Close</button>
      </dialog>
    </>
  );
}
