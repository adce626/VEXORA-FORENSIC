/**
 * @vitest-environment jsdom
 */
import { act, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import type { CaseData } from "../types";
import * as ipc from "../lib/ipc";
import { StoreProvider } from "../state/store";
import { ReportsPage } from "./ReportsPage";

let progress: (percent: number) => void = () => {};

vi.mock("../lib/ipc", async (original) => ({
  ...(await original<typeof ipc>()),
  sealState: vi.fn(async () => ({
    sealed: false,
    chainOk: true,
    chainEntries: 1,
    chainHead: "a".repeat(64),
    reports: [],
  })),
  exportReport: vi.fn(async () => ({ path: "report.docx", bytes: 1, sha256: "b".repeat(64) })),
  onHashProgress: vi.fn(async (cb: (p: { percent: number }) => void) => {
    progress = (percent) => cb({ percent });
    return () => {};
  }),
}));

// The app rebuilds this object on every render, so each call returns a new one.
const caseData = (id: string) =>
  ({ id, image: "mem.raw", procs: [], net: [], attack: [], timeline: [] }) as unknown as CaseData;
const page = (id: string) => (
  <StoreProvider>
    <ReportsPage data={caseData(id)} />
  </StoreProvider>
);

beforeEach(() => vi.clearAllMocks());

it("reads the seal once per case, not once per progress update", async () => {
  const { rerender } = render(page("FS-1"));
  for (let percent = 1; percent <= 5; percent++) {
    await act(async () => {
      progress(percent);
      rerender(page("FS-1"));
    });
  }
  expect(ipc.sealState).toHaveBeenCalledTimes(1);

  await act(async () => rerender(page("FS-2")));
  expect(ipc.sealState).toHaveBeenCalledTimes(2);
  expect(ipc.sealState).toHaveBeenLastCalledWith("FS-2");
});

it("reads the seal again after an export, which is what allows sealing", async () => {
  render(page("FS-1"));
  await act(async () => {});
  await act(async () => {
    fireEvent.click(screen.getAllByRole("button", { name: /DOCX/ })[0]);
  });
  expect(ipc.exportReport).toHaveBeenCalledTimes(1);
  expect(ipc.sealState).toHaveBeenCalledTimes(2);
});
