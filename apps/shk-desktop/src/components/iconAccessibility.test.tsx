// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { ArrowRight, X } from "lucide-react";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { AppNotice } from "./AppNotice";
import { Button } from "./Button";

describe("lucide icon accessibility", () => {
  it("keeps an explicit decorative icon hidden inside a named button", () => {
    const { container } = render(<Button icon={<X size={14} aria-hidden="true" />}>Close</Button>);

    expect(screen.getByRole("button", { name: "Close" })).toBeEnabled();
    expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
  });

  it("keeps the loading spinner hidden so the button name stays the label", () => {
    const { container } = render(<Button loading>Save</Button>);

    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
  });

  it("hides a bare icon by default", () => {
    const { container } = render(<ArrowRight size={18} />);

    expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
  });

  it("keeps aria-hidden when the only child is a title", () => {
    const { container } = render(
      <ArrowRight>
        <title>Next</title>
      </ArrowRight>,
    );

    expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
  });

  it("does not hide an icon that names itself", () => {
    render(<ArrowRight role="img" aria-label="Next" />);

    const icon = screen.getByRole("img", { name: "Next" });
    expect(icon).toHaveAttribute("aria-label", "Next");
    expect(icon).not.toHaveAttribute("aria-hidden");
  });

  it("keeps dismiss and alert icons out of the accessible name", () => {
    const { container } = render(
      <I18nProvider>
        <AppNotice message="Something failed" onDismiss={() => {}} />
      </I18nProvider>,
    );

    expect(screen.getByRole("alert")).toHaveTextContent("Something failed");
    expect(screen.getByRole("button", { name: "Dismiss" })).toBeInTheDocument();
    for (const icon of container.querySelectorAll("svg")) {
      expect(icon).toHaveAttribute("aria-hidden", "true");
    }
  });
});
