/**
 * @vitest-environment jsdom
 */
import { render, screen, fireEvent } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";
import { Toggle } from "./Bits";

describe("Toggle", () => {
  it("reflects the on state and calls onToggle", () => {
    const onToggle = vi.fn();
    const { rerender } = render(<Toggle on={false} onToggle={onToggle} label="x" />);
    const btn = screen.getByRole("button", { name: "x" });
    expect(btn.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(btn);
    expect(onToggle).toHaveBeenCalledOnce();

    rerender(<Toggle on={true} onToggle={onToggle} label="x" />);
    expect(screen.getByRole("button", { name: "x" }).getAttribute("aria-pressed")).toBe("true");
  });
});