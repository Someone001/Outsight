import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";

function mockJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("SurfaceShift Dashboard App", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders real empty overview state from backend API responses", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/api/v1/health")) {
        return Promise.resolve(
          mockJsonResponse({
            service: "SurfaceShift",
            version: "0.1.0",
            environment: "development",
            status: "ok",
            database: {
              reachable: true,
              state: "empty",
              message: "Database connected successfully.",
              counts: { projects: 0, domains: 0, assets: 0, scan_runs: 0, snapshots: 0, findings: 0 },
            },
          }),
        );
      }
      if (url.includes("/api/v1/overview")) {
        return Promise.resolve(
          mockJsonResponse({
            registered_domains: 0,
            verified_domains: 0,
            total_assets: 0,
            open_findings: 0,
            changes_detected: 0,
            latest_completed_scan: null,
            recent_scans: [],
          }),
        );
      }
      return Promise.resolve(mockJsonResponse([]));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/No assessments have been performed yet/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/SQLite: empty/i)).toBeInTheDocument();
  });

  it("distinguishes failed database connection on Overview", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/api/v1/health")) {
        return Promise.resolve(
          mockJsonResponse({
            service: "SurfaceShift",
            version: "0.1.0",
            environment: "development",
            status: "degraded",
            database: {
              reachable: false,
              state: "unavailable",
              message: "Failed to connect to the local SQLite database.",
              counts: null,
            },
          }),
        );
      }
      return Promise.resolve(
        mockJsonResponse({
          registered_domains: 0,
          verified_domains: 0,
          total_assets: 0,
          open_findings: 0,
          changes_detected: 0,
          latest_completed_scan: null,
          recent_scans: [],
        }),
      );
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Failed to connect to the local SQLite database/i)).toBeInTheDocument();
    });
  });

  it("shows error banner when backend is unreachable", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Connection refused"));

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Unable to reach the backend API/i)).toBeInTheDocument();
    });
  });
});
