// @vitest-environment jsdom
import { render } from "@testing-library/react";
import { expect, it } from "vitest";
import { StoreProvider } from "../state/store";
import { CaseProvider } from "../state/caseStore";
import { ArchivePage } from "./ArchivePage";

it("a zero score is green only when every plugin of the last scan succeeded", () => {
  const row = { image: "a.raw", system: "—", date: "2026-12-30", score: 0, level: "clean" as const };
  const { container } = render(
    <StoreProvider>
      <CaseProvider>
        <ArchivePage
          cases={[
            { ...row, id: "FULL", complete: true },
            { ...row, id: "FAILED", complete: false },
          ]}
          onOpen={() => {}}
        />
      </CaseProvider>
    </StoreProvider>,
  );
  const tones = [...container.querySelectorAll("article")].map((a) => a.getAttribute("data-kind"));
  expect(tones).toEqual(["clean", "pending"]);
});
