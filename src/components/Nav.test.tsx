/**
 * @vitest-environment jsdom
 */
import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { StoreProvider } from "../state/store";
import { Sidebar } from "./Nav";

const sidebar = (version: string | null, error: string | null) => (
  <StoreProvider>
    <Sidebar engineVersion={version} engineError={error} />
  </StoreProvider>
);

it("says why the engine was refused instead of calling it not detected", () => {
  const { rerender } = render(sidebar(null, "engine files do not match the manifest"));
  expect(screen.getByRole("alert").textContent).toBe("engine files do not match the manifest");
  expect(screen.getByText("غير متاح")).toBeInTheDocument();
  expect(screen.queryByText("غير مُكتشف")).toBeNull();

  rerender(sidebar("2.28.2", null));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("جاهز")).toBeInTheDocument();
});
