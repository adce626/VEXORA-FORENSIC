/**
 * @vitest-environment jsdom
 */
import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { StoreProvider } from "../state/store";
import { Rail, Sidebar } from "./Nav";
import { TitleBar } from "./TitleBar";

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

it("gives every screen its own icon, also in the rail without names", () => {
  const { container } = render(
    <StoreProvider>
      <Rail />
    </StoreProvider>,
  );
  const icons = [...container.querySelectorAll(".fs-rail-item svg")].map((svg) => svg.innerHTML);
  expect(icons).toHaveLength(10);
  expect(new Set(icons).size).toBe(10);
});

it("the title bar dot is green only when the engine is ready", () => {
  const bar = (state: "ready" | "refused" | "unchecked") => (
    <StoreProvider>
      <TitleBar engine="Volatility" state={state} />
    </StoreProvider>
  );
  const { container, rerender } = render(bar("ready"));
  const dot = () => container.querySelector(".fs-tb-dot")?.getAttribute("data-state");
  expect(dot()).toBe("ready");
  rerender(bar("refused"));
  expect(dot()).toBe("refused");
});
