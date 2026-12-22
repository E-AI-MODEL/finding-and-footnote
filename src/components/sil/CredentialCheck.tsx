import { useMutation } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { LoaderCircle } from "lucide-react";

import { Panel } from "./PageHero";
import { inspectFile, type FileOrigin } from "@/lib/credentials";
import { formatMoment } from "@/lib/sil.format";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-x-4 border-t py-2.5 sm:grid-cols-[10rem_minmax(0,1fr)]">
      <dt className="text-xs text-muted-foreground sm:pt-0.5">{label}</dt>
      <dd className="text-sm break-words">{children}</dd>
    </div>
  );
}

function Origin({ file }: { file: FileOrigin }) {
  const c = file.credentials;
  const ai = c?.steps.some((s) => s.ai) ?? false;
  return (
    <div className="tile mt-4 bg-secondary" aria-live="polite">
      <p className="text-base font-medium break-words">
        {!c ? "No Content Credentials in this file" : c.state === "broken" ? "The record no longer fits this file" : ai ? "Recorded as made with AI" : "This file has a signed record of its origin"}
      </p>
      <p className="mt-1 mb-3 text-sm text-muted-foreground break-words">{file.name}</p>
      <dl>
        {c && (
          <>
            {c.madeWith && <Row label="Made with">{c.madeWith}</Row>}
            {c.steps.map((s, i) => (
              <Row key={`${s.what}-${i}`} label={s.what}>
                {[s.source, s.software, formatMoment(s.when)].filter(Boolean).join(", ") || "No details recorded"}
              </Row>
            ))}
            <Row label="Other edits">{c.complete === true ? "The maker states that every step is recorded." : c.complete === false ? "The maker states that not every step is recorded." : "Not stated whether every step is recorded."}</Row>
            {c.earlierFiles > 0 && <Row label="Made from">{c.earlierFiles === 1 ? "1 earlier file" : `${c.earlierFiles} earlier files`}</Row>}
            <Row label="Signed by">
              {c.signer ?? "Not stated"}
              {c.signedAt && `, ${formatMoment(c.signedAt) ?? c.signedAt}`}
              {c.state === "intact" && !c.signerTrusted && <span className="block text-muted-foreground">The signature is valid. The signer was not checked against a trust list.</span>}
            </Row>
          </>
        )}
        {file.author && <Row label="Author named in the file">{file.author}<span className="block text-muted-foreground">Unsigned metadata: anyone can write this.</span></Row>}
        <Row label="SHA-256"><span className="font-mono text-xs break-all">{file.sha256}</span></Row>
      </dl>
      <p className="mt-2 border-t pt-3 text-xs leading-relaxed text-muted-foreground">
        {c
          ? "This shows how the file was recorded as made. It does not show whether the content is right, who gave the instruction, or what was changed before this record."
          : "That proves nothing about how it was made. Many files never had credentials, and saving or converting a file often removes them."}
      </p>
    </div>
  );
}

/** Reads the Content Credentials (C2PA) of a file someone already has. Nothing is uploaded. */
export function CredentialCheck() {
  const check = useMutation({ mutationFn: inspectFile });
  return (
    <Panel id="origin-title" title="Check where a file came from">
      <p className="text-sm leading-relaxed text-muted-foreground">Read the Content Credentials (C2PA) in a PDF or image: which software or AI model made it, when, and who signed that. The file stays on your device.</p>
      <label className="press mt-4 inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-input bg-card px-4 text-sm font-medium focus-within:outline-2 focus-within:outline-ring hover:bg-accent">
        {check.isPending ? <LoaderCircle className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
        {check.isPending ? "Reading…" : "Choose a file"}
        <input type="file" className="sr-only" disabled={check.isPending} accept="application/pdf,image/jpeg,image/png,image/webp,image/avif,image/heic,image/tiff"
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) check.mutate(file);
            event.target.value = "";
          }} />
      </label>
      {check.isError && <p role="alert" className="mt-3 text-sm">{check.error.message || "This file could not be read."}</p>}
      {check.data && !check.isPending && <Origin file={check.data} />}
    </Panel>
  );
}
