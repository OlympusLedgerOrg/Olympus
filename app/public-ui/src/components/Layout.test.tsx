import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SkinProvider } from "../skins/SkinProvider";

vi.mock("../lib/storage", () => ({
  hasStoredAdminKey: vi.fn(),
  getStoredApiKey: vi.fn(() => ""),
}));

// Heavy / animated subcomponents are excluded from coverage in phase 4 and
// would force big mock surfaces here — stub them to keep the test isolated
// to Layout's own nav/route logic.
vi.mock("./GlyphRain", () => ({ default: () => <div data-testid="glyph-rain" /> }));
vi.mock("./CrtOverlay", () => ({ default: () => <div data-testid="crt-overlay" /> }));
vi.mock("./GlitchMentorPopups", () => ({ default: () => <div data-testid="mentor" /> }));
vi.mock("./SkylineBackdrop", () => ({ default: () => <div data-testid="skyline" /> }));
vi.mock("./SkinSelector", () => ({ default: () => <div data-testid="skin-selector" /> }));
vi.mock("./WhoAmIChip", () => ({ default: () => <div data-testid="whoami" /> }));

// Layout reads the build channel through useReleaseChannel, which is a
// React Query hook over /health. Mocked here so Layout's own tests keep
// rendering without a QueryClientProvider; the preview/stable branch is
// exercised explicitly in the two channel tests below.
vi.mock("../hooks/useReleaseChannel", () => ({
  useReleaseChannel: vi.fn(),
}));

// The GODMODE entry reads the shared /auth/whoami query; stubbed to "not
// confirmed" here. Layout.godmode.test.tsx drives the real query.
vi.mock("../hooks/useWhoAmI", () => ({
  useWhoAmI: vi.fn(() => ({ status: "pending" })),
  isConfirmedAdmin: vi.fn(() => false),
}));

import { hasStoredAdminKey } from "../lib/storage";
import { useReleaseChannel } from "../hooks/useReleaseChannel";
import Layout from "./Layout";

const mockedHasStoredAdminKey = vi.mocked(hasStoredAdminKey);
const mockedUseReleaseChannel = vi.mocked(useReleaseChannel);

const STABLE_CHANNEL = { info: null, isPreview: false };

function renderLayout(path = "/", children: React.ReactNode = <div>child content</div>) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <SkinProvider>
        <Layout>{children}</Layout>
      </SkinProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mockedHasStoredAdminKey.mockReset();
  mockedUseReleaseChannel.mockReset();
  mockedUseReleaseChannel.mockReturnValue(STABLE_CHANNEL);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("<Layout>", () => {
  it("renders the OLYMPUS_PROTOCØL header logo + footer + children", () => {
    mockedHasStoredAdminKey.mockReturnValue(false);
    renderLayout("/", <div>page body</div>);
    // The literal "OLYMPUS_PROTOCØL" appears exactly twice: header logo and
    // footer copyright. Asserting the exact count catches the removal of
    // either one (a >= 1 assertion would silently pass if one disappeared).
    expect(screen.getAllByText(/OLYMPUS_PROTOCØL/i)).toHaveLength(2);
    expect(screen.getByText(/PROJECT_MAYHEM/i)).toBeInTheDocument();
    expect(screen.getByText(/page body/)).toBeInTheDocument();
  });

  it("shows the pre-v1 disposable database notice", () => {
    mockedHasStoredAdminKey.mockReturnValue(false);
    renderLayout("/");
    expect(
      screen.getByRole("status", { name: /pre-v1 data durability notice/i }),
    ).toHaveTextContent(/development databases are disposable/i);
    expect(screen.getByText(/not permanent public-interest records/i)).toBeInTheDocument();
  });

  it("hides KEYS before an admin session is confirmed", () => {
    mockedHasStoredAdminKey.mockReturnValue(false);
    renderLayout("/");
    expect(screen.getByRole("link", { name: /VERIFY/i })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^KEYS$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^USERS$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^SBTs$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^GODMODE$/i })).not.toBeInTheDocument();
  });

  it("reveals USERS and SBTs when an admin key is stored, but not GODMODE by itself", () => {
    mockedHasStoredAdminKey.mockReturnValue(true);
    renderLayout("/");
    expect(screen.queryByRole("link", { name: /^KEYS$/i })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^USERS$/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^SBTs$/i })).toBeInTheDocument();
    // GODMODE follows the server-confirmed session key, not the operator key.
    expect(screen.queryByRole("link", { name: /^GODMODE$/i })).not.toBeInTheDocument();
  });

  it("has no COMMIT tab in the top bar", () => {
    mockedHasStoredAdminKey.mockReturnValue(true);
    renderLayout("/commit");
    expect(screen.queryByRole("link", { name: /^COMMIT$/i })).not.toBeInTheDocument();
    expect(document.querySelector('header a[href="/commit"]')).toBeNull();
  });

  it("highlights the active nav link based on the current route", () => {
    mockedHasStoredAdminKey.mockReturnValue(true);
    renderLayout("/admin/users");
    const keysLink = screen.getByRole("link", { name: /^USERS$/i });
    const verifyLink = screen.getByRole("link", { name: /VERIFY/i });
    // Assert the active/inactive distinction without hardcoding the skin's
    // accent colour: the active link (current route = /admin/users) must render a
    // different colour than an inactive one. Decouples the test from the
    // concrete RGB value the SkinProvider happens to use. Read the inline
    // declaration, not getComputedStyle: jsdom >= 31 resolves var() there,
    // and with no skin stylesheet loaded every token resolves to the same
    // initial colour, so computed values can no longer tell the two apart.
    const keysColor = keysLink.style.color;
    const verifyColor = verifyLink.style.color;
    expect(keysColor).toBe("var(--accent)");
    expect(keysColor).not.toBe(verifyColor);
  });

  it("renders the WhoAmIChip + SkinSelector stubs in the header", () => {
    mockedHasStoredAdminKey.mockReturnValue(true);
    renderLayout("/");
    expect(screen.getByTestId("whoami")).toBeInTheDocument();
    expect(screen.getByTestId("skin-selector")).toBeInTheDocument();
  });

  it("shows the ENCRYPTED status pip at the right of the header", () => {
    mockedHasStoredAdminKey.mockReturnValue(false);
    renderLayout("/");
    expect(screen.getByText(/ENCRYPTED/)).toBeInTheDocument();
  });

  it("shows the preview notice, with its tag, on a preview build", () => {
    mockedHasStoredAdminKey.mockReturnValue(false);
    mockedUseReleaseChannel.mockReturnValue({
      isPreview: true,
      info: {
        stage: "pre-v1",
        production_trust_ready: false,
        data_durability: "development-disposable",
        notice: "",
        channel: "preview",
        preview_tag: "preview-v0.10.0-rc.1",
      },
    });
    renderLayout("/");
    const notice = screen.getByTestId("preview-channel-notice");
    expect(notice).toHaveTextContent(/NOT FOR PRODUCTION USE/i);
    expect(notice).toHaveTextContent(/starts without production secrets/i);
    expect(notice).toHaveTextContent(/preview-v0\.10\.0-rc\.1/);
  });

  it("shows no preview notice on a stable build, or before /health answers", () => {
    mockedHasStoredAdminKey.mockReturnValue(false);
    // Default mock is the "not yet known" state (info: null, isPreview: false),
    // which must render as no claim rather than as a production claim.
    renderLayout("/");
    expect(screen.queryByTestId("preview-channel-notice")).not.toBeInTheDocument();

    mockedUseReleaseChannel.mockReturnValue({
      isPreview: false,
      info: {
        stage: "pre-v1",
        production_trust_ready: false,
        data_durability: "development-disposable",
        notice: "",
        channel: "stable",
        preview_tag: null,
      },
    });
    renderLayout("/");
    expect(screen.queryByTestId("preview-channel-notice")).not.toBeInTheDocument();
  });
});
