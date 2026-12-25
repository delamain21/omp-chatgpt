/**
 * Loopback OAuth callback server (strictly 127.0.0.1) and HTML pages for
 * OpenAI Sign in with ChatGPT (SIWC).
 */

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { redactSecrets } from "./errors.js";
import {
  SiwcAuthError,
  isSafeClientId,
  timingSafeEqualStrings,
} from "./auth-common.js";
import {
  CALLBACK_HOST,
  CALLBACK_PATH,
  DEFAULT_LOGIN_TIMEOUT_MS,
} from "./protocol.js";

export interface LoopbackCallback {
  code: string;
  clientId?: string;
  state: string;
}

export interface LoopbackOptions {
  state: string;
  preferredPort?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  validate?: (callback: LoopbackCallback) => string | undefined;
}

export interface LoopbackSession {
  redirectUri: string;
  waitForCallback(): Promise<LoopbackCallback>;
  close(): Promise<void>;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderPage(title: string, message: string, ok: boolean): string {
  const accent = ok ? "#1a7f37" : "#cf222e";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:3rem 1rem;background:#f6f8fa;color:#1f2328}
main{max-width:34rem;margin:0 auto;background:#fff;border:1px solid #d0d7de;border-radius:12px;padding:2rem;text-align:center}
h1{margin:0 0 .75rem;font-size:1.35rem;color:${accent}}
p{margin:0;line-height:1.5;color:#57606a}
</style>
</head>
<body><main><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p></main></body>
</html>`;
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  try {
    res.statusCode = status;
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Connection", "close");
    res.end(html);
  } catch {
    // client disconnected
  }
}

export async function startLoopbackServer(options: LoopbackOptions): Promise<LoopbackSession> {
  if (options.signal?.aborted) {
    throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
  }
  const { promise, resolve, reject } = Promise.withResolvers<LoopbackCallback>();
  // close() can reject before waitForCallback() attaches a handler.
  void promise.catch(() => {});
  let settled = false;
  let closed = false;
  let listening = false;
  let waitStarted = false;
  let cancelTimeout: (() => void) | undefined;
  let removeAbortListener: (() => void) | undefined;

  const cleanupWaiters = () => {
    cancelTimeout?.();
    cancelTimeout = undefined;
    removeAbortListener?.();
    removeAbortListener = undefined;
  };

  const settleResolve = (callback: LoopbackCallback) => {
    if (settled) return;
    settled = true;
    cleanupWaiters();
    resolve(callback);
  };

  const settleReject = (error: Error) => {
    if (settled) return;
    settled = true;
    cleanupWaiters();
    reject(error);
  };

  const handleRequest = (req: IncomingMessage, res: ServerResponse) => {
    const method = req.method ?? "GET";
    const requestUrl = new URL(req.url ?? "/", `http://${CALLBACK_HOST}`);
    if (method !== "GET" || requestUrl.pathname !== CALLBACK_PATH) {
      sendHtml(res, 404, renderPage("Not found", "This is the local OMP sign-in callback listener.", false));
      return;
    }
    if (settled) {
      sendHtml(res, 409, renderPage("Sign-in already handled", "You can close this tab and return to OMP.", true));
      return;
    }
    const params = requestUrl.searchParams;
    const returnedState = params.get("state") ?? "";
    if (!returnedState || !timingSafeEqualStrings(returnedState, options.state)) {
      sendHtml(res, 400, renderPage("Sign-in rejected", "The sign-in state did not match this request. Return to OMP and try again.", false));
      return;
    }
    const errorCode = params.get("error");
    if (errorCode) {
      const description = redactSecrets(params.get("error_description") ?? "");
      const code = redactSecrets(errorCode);
      const detail = description ? `${code}: ${description}` : code;
      sendHtml(
        res,
        400,
        renderPage("Sign-in cancelled", description || "The ChatGPT sign-in was cancelled or denied. You can close this tab.", false),
      );
      settleReject(new SiwcAuthError(code, `ChatGPT sign-in failed: ${detail}`, { status: 400, error: code, errorDescription: description }));
      return;
    }
    const code = params.get("code") ?? "";
    if (!code) {
      sendHtml(res, 400, renderPage("Sign-in failed", "The callback did not include an authorization code. Return to OMP and try again.", false));
      settleReject(new SiwcAuthError("callback_missing_code", "Sign-in callback did not include an authorization code."));
      return;
    }
    const rawClientId = params.get("client_id");
    let clientId: string | undefined;
    if (rawClientId !== null && rawClientId.trim() !== "") {
      if (!isSafeClientId(rawClientId)) {
        sendHtml(res, 400, renderPage("Sign-in rejected", "The callback contained an invalid client_id.", false));
        settleReject(new SiwcAuthError("callback_invalid_client_id", "Sign-in callback contained an invalid client_id."));
        return;
      }
      clientId = rawClientId.trim();
    }
    const callback: LoopbackCallback = { code, state: returnedState, ...(clientId ? { clientId } : {}) };
    const validationError = options.validate?.(callback);
    if (validationError) {
      sendHtml(res, 400, renderPage("Sign-in rejected", validationError, false));
      settleReject(new SiwcAuthError("client_id_mismatch", validationError));
      return;
    }
    sendHtml(res, 200, renderPage("Signed in", "Sign-in received. You can close this tab and return to OMP.", true));
    settleResolve(callback);
  };

  const server = createServer((req, res) => {
    try {
      handleRequest(req, res);
    } catch {
      sendHtml(res, 500, renderPage("Sign-in error", "An unexpected error occurred in the local callback listener.", false));
    }
  });

  // Persistent listener: startup failures are surfaced through listen(), while
  // runtime server errors reject the callback promise instead of escaping.
  server.on("error", (error: Error) => {
    if (!listening) return;
    settleReject(error);
  });

  const listen = async (port: number): Promise<number> => {
    if (options.signal?.aborted) {
      throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
    }
    const deferred = Promise.withResolvers<number>();
    const onError = (error: Error) => {
      server.removeListener("listening", onListening);
      deferred.reject(error);
    };
    const onListening = () => {
      server.removeListener("error", onError);
      listening = true;
      const address = server.address();
      if (address && typeof address === "object") deferred.resolve(address.port);
      else deferred.reject(new Error("Loopback server did not report a port."));
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, CALLBACK_HOST);
    return deferred.promise;
  };

  let port: number;
  const preferred = options.preferredPort;
  try {
    port = await listen(preferred !== undefined && preferred > 0 ? preferred : 0);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (preferred !== undefined && preferred > 0 && (code === "EADDRINUSE" || code === "EACCES")) {
      port = await listen(0);
    } else {
      throw error;
    }
  }

  const redirectUri = `http://${CALLBACK_HOST}:${port}${CALLBACK_PATH}`;

  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    cleanupWaiters();
    if (!settled) {
      settled = true;
      reject(new SiwcAuthError("aborted", "Sign-in was cancelled."));
    }
    if (!listening) return;
    listening = false;
    const deferred = Promise.withResolvers<void>();
    try {
      server.close(() => deferred.resolve());
      if ("closeAllConnections" in server && typeof server.closeAllConnections === "function") {
        const closeAll = server.closeAllConnections;
        closeAll.call(server);
      }
    } catch {
      deferred.resolve();
    }
    await deferred.promise;
  };

  const waitForCallback = (): Promise<LoopbackCallback> => {
    if (waitStarted) return promise;
    waitStarted = true;
    if (settled) return promise;
    const timeoutMs = options.timeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS;
    const timer = setTimeout(() => {
      settleReject(
        new SiwcAuthError(
          "timeout",
          `Timed out after ${Math.round(timeoutMs / 1000)}s waiting for the ChatGPT sign-in callback. Run /login chatgpt to try again.`,
        ),
      );
    }, timeoutMs);
    cancelTimeout = () => clearTimeout(timer);
    const parentSignal = options.signal;
    if (parentSignal) {
      if (parentSignal.aborted) {
        settleReject(new SiwcAuthError("aborted", "Sign-in was cancelled."));
        return promise;
      }
      const onAbort = () => settleReject(new SiwcAuthError("aborted", "Sign-in was cancelled."));
      parentSignal.addEventListener("abort", onAbort, { once: true });
      removeAbortListener = () => parentSignal.removeEventListener("abort", onAbort);
    }
    return promise;
  };

  return { redirectUri, waitForCallback, close };
}
