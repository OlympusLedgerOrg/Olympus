// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * COMMIT left the shared top bar, but `/commit` itself must keep working:
 * the real App routes and the real Layout, with the startup gates passed
 * through and each page stubbed.
 */
import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const { passThrough, stub } = vi.hoisted(() => ({
  passThrough: ({ children }: { children: React.ReactNode }) => children,
  stub: (name: string) => ({ default: () => <div data-testid={`page-${name}`} /> }),
}));
vi.mock("./components/StartupErrorScreen", () => ({ default: passThrough }));
vi.mock("./components/DbErrorGate", () => ({ default: passThrough }));
vi.mock("./components/StartupGate", () => ({ default: passThrough }));
vi.mock("./components/InitialSecretsModal", () => ({ default: () => null }));
vi.mock("./components/ScopeBanner", () => ({ default: () => null }));
vi.mock("./hooks/useReleaseChannel", () => ({
  useReleaseChannel: () => ({ info: null, isPreview: false }),
}));
vi.mock("./pages/HomePage", () => stub("verify"));
vi.mock("./pages/RecordDetailPage", () => stub("record"));
vi.mock("./pages/DatasetPage", () => stub("dataset"));
vi.mock("./pages/AdminPage", () => stub("keys"));
vi.mock("./pages/AdminUsersPage", () => stub("users"));
vi.mock("./pages/CredentialsPage", () => stub("credentials"));
vi.mock("./pages/GodmodePage", () => stub("godmode"));
vi.mock("./pages/IngestPage", () => stub("commit"));

import App from "./App";

afterEach(() => {
  window.history.pushState({}, "", "/");
});

describe("/commit route", () => {
  it("still opens the commit page, with no COMMIT tab in the header", () => {
    window.history.pushState({}, "", "/commit");
    render(<App />);
    expect(screen.getByTestId("page-commit")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^COMMIT$/ })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^VERIFY$/ })).toBeInTheDocument();
  });
});
