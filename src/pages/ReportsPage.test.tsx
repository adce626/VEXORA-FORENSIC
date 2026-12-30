/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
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
  sealCase: vi.fn(async () => ({ sealed: true, sealedUtc: "t", chainOk: true, chainEntries: 2, chainHead: "a".repeat(64), reports: [], signature: null })),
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
afterEach(cleanup);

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

it("signs the seal unless the analyst turns it off for that seal", async () => {
  const ready = { ...(await ipc.sealState("x")), reports: [{ name: "r", size: 1, sha256: "c" }] };
  vi.mocked(ipc.sealState).mockResolvedValue(ready);
  const sealButton = () => screen.getByRole("button", { name: /اختم القضية|Seal the case/ });
  const signing = () => screen.getByRole<HTMLInputElement>("checkbox", { name: /وقّع الختم|Sign the seal/ });

  const { rerender } = render(page("FS-1"));
  await act(async () => {});
  expect(signing().checked).toBe(true);
  fireEvent.click(signing());
  // The choice belongs to one case: the next one signs again.
  await act(async () => rerender(page("FS-2")));
  expect(signing().checked).toBe(true);
  fireEvent.click(signing());
  await act(async () => {
    fireEvent.click(sealButton());
  });
  expect(ipc.sealCase).toHaveBeenLastCalledWith("FS-2", false);
  expect(screen.getByText(/^(غير موقّعة|not signed)$/)).toBeTruthy();

  await act(async () => rerender(page("FS-3")));
  await act(async () => {
    fireEvent.click(sealButton());
  });
  expect(ipc.sealCase).toHaveBeenLastCalledWith("FS-3", true);
});

it("keeps hashes, dates and paths left to right inside Arabic text", async () => {
  const sealHash = "626f".padEnd(64, "0");
  vi.mocked(ipc.sealState).mockResolvedValue({
    ...(await ipc.sealState("x")),
    sealed: true,
    sealedUtc: "2026-12-30T14:38:51Z",
    sealHash,
  });
  render(page("FS-1"));
  await act(async () => {});
  // Each value is its own left-to-right run, apart from the Arabic label.
  const run = (text: string) => screen.getByText(text, { selector: '[dir="ltr"]' });
  expect(run(`${sealHash.slice(0, 32)}…`)).toBeTruthy();
  expect(run(`${"a".repeat(32)}…`)).toBeTruthy();
  expect(document.body.textContent).toContain("\u20662026-12-30T14:38:51Z\u2069");
});
