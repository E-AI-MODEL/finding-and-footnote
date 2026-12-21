import type { ResponsesEvent } from "@lovable.dev/ai-gateway";
import { describe, expect, it } from "vitest";

import type { DeepSearchInput } from "@/lib/deep-search";
import { chooseDeeperCandidate, type SelectionStream } from "@/lib/deep-search.server";

const input: DeepSearchInput = {
  answer: "The due date was changed at one source.",
  scope: { identifiers: ["CVE-2030-12345"], focus: ["remediation due date"], keywords: [] },
  candidates: [
    { id: "lead-1", query: "CVE-2030-12345 severity", label: "Severity", basis: "Severity was not checked yet." },
    { id: "lead-2", query: "GHSA-jfh8-c2jp-5v3q", label: "Alias", basis: "This alias was also covered." },
  ],
};

function textEvent(text: string): ResponsesEvent {
  return {
    type: "response.output_text.done",
    text,
    content_index: 0,
    item_id: "message-1",
    logprobs: [],
    output_index: 0,
    sequence_number: 1,
  };
}

function replies(text: string): SelectionStream {
  return async () => ({
    async *[Symbol.asyncIterator]() {
      yield textEvent(text);
    },
  });
}

describe("AI-guided deeper search", () => {
  it("selects only a supplied candidate and returns no model prose", async () => {
    const choice = await chooseDeeperCandidate(input, replies('{"candidate_id":"lead-2"}'));
    expect(choice).toEqual({ candidate: input.candidates[1], used_ai: true });
    expect(Object.keys(choice)).toEqual(["candidate", "used_ai"]);
  });

  it("rejects an invented candidate and keeps the deterministic first lead", async () => {
    const choice = await chooseDeeperCandidate(input, replies('{"candidate_id":"invented"}'));
    expect(choice).toEqual({ candidate: input.candidates[0], used_ai: false });
  });

  it("uses the first lead after a failure without another AI call", async () => {
    let calls = 0;
    const failing: SelectionStream = async () => {
      calls += 1;
      throw new Error("AI unavailable");
    };
    const choice = await chooseDeeperCandidate(input, failing);
    expect(choice).toEqual({ candidate: input.candidates[0], used_ai: false });
    expect(calls).toBe(1);
  });
});
