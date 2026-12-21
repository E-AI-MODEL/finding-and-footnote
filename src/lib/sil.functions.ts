import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { callBackend } from "./sil.server";
import { historySchema, resultSchema, runListSchema, statusSchema } from "./sil.schema";

const runId = z.object({ id: z.string().regex(/^[0-9a-f]{32}$/) });

export const startRun = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ question: z.string().trim().min(2).max(600) }).parse(d))
  .handler(({ data }) =>
    callBackend("/v1/runs", z.strictObject({ id: runId.shape.id, state: z.literal("queued") }), {
      method: "POST",
      body: { question: data.question },
    }),
  );

export const listRuns = createServerFn({ method: "GET" }).handler(() => callBackend("/v1/runs", runListSchema));

export const getRunStatus = createServerFn({ method: "GET" })
  .inputValidator((d) => runId.parse(d))
  .handler(({ data }) => callBackend(`/v1/runs/${data.id}`, statusSchema));

export const getRunResult = createServerFn({ method: "GET" })
  .inputValidator((d) => runId.parse(d))
  .handler(({ data }) => callBackend(`/v1/runs/${data.id}/result`, resultSchema));

export const cancelRun = createServerFn({ method: "POST" })
  .inputValidator((d) => runId.parse(d))
  .handler(({ data }) => callBackend(`/v1/runs/${data.id}/cancel`, statusSchema, { method: "POST" }));

export const getHistory = createServerFn({ method: "GET" }).handler(() =>
  callBackend("/v1/history", historySchema),
);
