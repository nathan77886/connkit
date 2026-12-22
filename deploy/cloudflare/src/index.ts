import { Container, getContainer } from "@cloudflare/containers";

export interface Env {
  CONNKIT_CONTAINER: DurableObjectNamespace<ConnKitContainer>;

  // Non-secret vars (wrangler.jsonc)
  CONNKIT_DB_DRIVER: string;
  CONNKIT_R2_BUCKET: string;
  CONNKIT_R2_KEY: string;
  CONNKIT_R2_REGION: string;
  CONNKIT_R2_CACHE_TTL: string;
  CONNKIT_MCP_ADDR: string;
  CONNKIT_MCP_ORIGINS?: string;

  // Secrets (`wrangler secret put`)
  CONNKIT_MASTER_KEY: string;
  CONNKIT_R2_ENDPOINT: string;
  CONNKIT_R2_ACCESS_KEY_ID: string;
  CONNKIT_R2_SECRET_ACCESS_KEY: string;
}

/**
 * ConnKitContainer runs the single-container connkit-mcp process (with connkit-rdp).
 *
 * - Scale to Zero: automatically sleeps after 5 minutes of inactivity to stay
 *   comfortably within the $5/month Cloudflare Workers Paid plan.
 * - Stateless: loads encrypted configuration from R2 on wake-up and caches it
 *   in memory with ETag/TTL validation.
 * - Public security: anonymous listener and CONNKIT_MCP_TRUSTED_CIDRS are
 *   intentionally omitted; all MCP requests must present a valid Bearer token.
 */
export class ConnKitContainer extends Container<Env> {
  defaultPort = 8081;
  sleepAfter = "5m";
  enableInternet = true;

  override get envVars(): Record<string, string> {
    return {
      CONNKIT_DB_DRIVER: this.env.CONNKIT_DB_DRIVER || "r2",
      CONNKIT_MCP_ADDR: this.env.CONNKIT_MCP_ADDR || ":8081",
      CONNKIT_MCP_ORIGINS: this.env.CONNKIT_MCP_ORIGINS || "",
      CONNKIT_R2_BUCKET: this.env.CONNKIT_R2_BUCKET,
      CONNKIT_R2_KEY: this.env.CONNKIT_R2_KEY || "connkit/config.enc.json",
      CONNKIT_R2_REGION: this.env.CONNKIT_R2_REGION || "auto",
      CONNKIT_R2_CACHE_TTL: this.env.CONNKIT_R2_CACHE_TTL || "60s",
      CONNKIT_MASTER_KEY: this.env.CONNKIT_MASTER_KEY,
      CONNKIT_R2_ENDPOINT: this.env.CONNKIT_R2_ENDPOINT,
      CONNKIT_R2_ACCESS_KEY_ID: this.env.CONNKIT_R2_ACCESS_KEY_ID,
      CONNKIT_R2_SECRET_ACCESS_KEY: this.env.CONNKIT_R2_SECRET_ACCESS_KEY,
      // Explicitly never enable anonymous / trusted CIDR bypass on public internet.
      CONNKIT_MCP_ANONYMOUS_ADDR: "",
      CONNKIT_MCP_TRUSTED_CIDRS: "",
    };
  }

  override onStart(): void {
    console.log("ConnKitContainer started");
  }

  override onStop(): void {
    console.log("ConnKitContainer stopped (scaled to zero)");
  }

  override onError(error: unknown): void {
    console.error("ConnKitContainer error:", error);
  }
}

const ALLOWED_PATHS = ["/mcp", "/mcp/upload", "/mcp/reload"];

function isAllowedPath(pathname: string): boolean {
  if (ALLOWED_PATHS.includes(pathname)) {
    return true;
  }
  return pathname.startsWith("/mcp/upload-tasks/");
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Lightweight edge health check without waking the container.
    if (url.pathname === "/worker-healthz") {
      return new Response("ok\n", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }

    // Container health check (wakes container if sleeping).
    if (url.pathname === "/healthz") {
      const container = getContainer(env.CONNKIT_CONTAINER, "primary");
      return container.fetch(request);
    }

    if (!isAllowedPath(url.pathname)) {
      return new Response("Not Found", { status: 404 });
    }

    // Fast-reject unauthenticated requests at the Worker edge before waking
    // the container, preventing internet scanners from incurring cold-start costs.
    const auth = request.headers.get("Authorization") || "";
    if (!auth.startsWith("Bearer ") || auth.length <= "Bearer ".length) {
      return new Response("API key required\n", {
        status: 401,
        headers: {
          "WWW-Authenticate": "Bearer",
          "content-type": "text/plain; charset=utf-8",
        },
      });
    }

    // Route all authenticated MCP traffic (Streamable HTTP, SSE, uploads, reload)
    // to a single named container instance so RDP desktop sessions and async
    // archive upload tasks remain affine while active, then scale to zero on idle.
    const container = getContainer(env.CONNKIT_CONTAINER, "primary");
    return container.fetch(request);
  },
};
