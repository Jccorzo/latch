// The web server of the browser tests. One origin serves everything a page
// needs, as a web app's own server would:
//
// - the built package, under /pkg/;
// - the test's TypeScript, with its types removed by Node (no bundler);
// - the relay, under /v1/, passed through to the reference relay, so that
//   the page talks to its own origin (the reference relay does not answer
//   cross-origin requests);
// - /control, which carries a request to the workstation's side.
//
// Every response carries a strict Content-Security-Policy: only this origin,
// no `eval`, and `'wasm-unsafe-eval'`, which a page with a policy needs to
// compile any WebAssembly.

import fs from "node:fs";
import http from "node:http";
import { stripTypeScriptTypes } from "node:module";
import net from "node:net";
import path from "node:path";
import { packageDir } from "../support/env.ts";

export const CONTENT_SECURITY_POLICY =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'";

const PAGE = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>latch-crypto-web tests</title>
<script type="module" src="/test/browser/page.ts"></script>
</html>
`;

export interface TestServer {
  origin: string;
  /** Where /v1/ goes. Set once the relay runs. */
  relay: { host: string; port: number } | undefined;
  /** The path of every request, in order. */
  requests: string[];
  control: (message: Record<string, unknown>) => Promise<Record<string, unknown>>;
  close(): Promise<void>;
}

/** The test's TypeScript as a browser takes it. */
function script(file: string): string {
  const source = fs.readFileSync(file, "utf8");
  return stripTypeScriptTypes(source).replaceAll('from "@latch/crypto-web"', 'from "/pkg/index.js"');
}

export async function startServer(): Promise<TestServer> {
  const dist = path.join(packageDir, "dist");
  const tests = path.join(packageDir, "test");
  const state: TestServer = {
    origin: "",
    relay: undefined,
    requests: [],
    control: () => Promise.reject(new Error("no control yet")),
    close: () => Promise.resolve(),
  };

  const send = (response: http.ServerResponse, status: number, type: string, body: string | Buffer) => {
    response.writeHead(status, {
      "content-type": type,
      "content-security-policy": CONTENT_SECURITY_POLICY,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    response.end(body);
  };

  /** A file below `root`, or undefined when the path leaves it. */
  const below = (root: string, relative: string): string | undefined => {
    const file = path.resolve(root, relative);
    return file.startsWith(root + path.sep) && fs.existsSync(file) && fs.statSync(file).isFile() ? file : undefined;
  };

  const server = http.createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    state.requests.push(`${request.method} ${url.pathname}`);

    if (url.pathname.startsWith("/v1/")) {
      if (state.relay === undefined) return send(response, 503, "text/plain", "no relay yet");
      const onward = http.request(
        { host: state.relay.host, port: state.relay.port, method: request.method, path: request.url, headers: request.headers },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.pipe(response);
        },
      );
      onward.on("error", () => send(response, 502, "text/plain", "the relay did not answer"));
      request.pipe(onward);
      return;
    }
    if (url.pathname === "/control" && request.method === "POST") {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => {
        state
          .control(JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>)
          .then(
            (ok) => send(response, 200, "application/json", JSON.stringify({ ok })),
            (error: unknown) => send(response, 200, "application/json", JSON.stringify({ error: String(error) })),
          );
      });
      return;
    }
    if (request.method !== "GET") return send(response, 405, "text/plain", "no");
    if (url.pathname === "/favicon.ico") return send(response, 204, "image/x-icon", "");
    if (url.pathname === "/") return send(response, 200, "text/html; charset=utf-8", PAGE);
    // At the root, so that the worker's scope is the whole origin.
    if (url.pathname === "/sw.js") return send(response, 200, "text/javascript", 'import "/test/browser/worker.ts";\n');
    if (url.pathname.startsWith("/pkg/")) {
      const file = below(dist, url.pathname.slice("/pkg/".length));
      if (file?.endsWith(".js")) return send(response, 200, "text/javascript", fs.readFileSync(file));
      if (file?.endsWith(".wasm")) return send(response, 200, "application/wasm", fs.readFileSync(file));
    }
    if (url.pathname.startsWith("/test/") && url.pathname.endsWith(".ts")) {
      const file = below(tests, url.pathname.slice("/test/".length));
      if (file !== undefined) return send(response, 200, "text/javascript", script(file));
    }
    send(response, 404, "text/plain", "not found");
  });

  // The daemon's connection to the relay is a WebSocket: bytes both ways.
  const upgraded = new Set<import("node:stream").Duplex>();
  server.on("upgrade", (request, socket, head) => {
    if (state.relay === undefined) return socket.destroy();
    upgraded.add(socket);
    socket.on("close", () => upgraded.delete(socket));
    const onward = net.connect(state.relay.port, state.relay.host, () => {
      const lines = [`${request.method} ${request.url} HTTP/1.1`];
      for (let index = 0; index < request.rawHeaders.length; index += 2) {
        lines.push(`${request.rawHeaders[index]}: ${request.rawHeaders[index + 1]}`);
      }
      onward.write(`${lines.join("\r\n")}\r\n\r\n`);
      onward.write(head);
      socket.pipe(onward).pipe(socket);
    });
    onward.on("error", () => socket.destroy());
    socket.on("error", () => onward.destroy());
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as net.AddressInfo;
  state.origin = `http://127.0.0.1:${port}`;
  state.close = () =>
    new Promise<void>((resolve) => {
      for (const socket of upgraded) socket.destroy();
      server.closeAllConnections();
      server.close(() => resolve());
    });
  return state;
}
