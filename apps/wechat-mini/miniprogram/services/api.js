const session = require("./session");

function configuration() {
  const ext = wx.getExtConfigSync ? wx.getExtConfigSync() : {};
  const account = wx.getAccountInfoSync ? wx.getAccountInfoSync() : { miniProgram: { envVersion: "release" } };
  const baseUrl = typeof ext.apiBaseUrl === "string" ? ext.apiBaseUrl.replace(/\/+$/, "") : "";
  const envVersion = account.miniProgram.envVersion;
  if (envVersion === "release") {
    const origin = productionOrigin(baseUrl);
    const allowlist = Array.isArray(ext.apiAllowedOrigins) ? ext.apiAllowedOrigins : [];
    if (allowlist.length < 1 || allowlist.length > 16 ||
        !allowlist.every((entry) => typeof entry === "string" && productionOrigin(entry) === entry) ||
        !allowlist.includes(origin)) {
      throw new Error("PRODUCTION_API_ORIGIN_NOT_ENROLLED");
    }
  } else if (!/^https:\/\//.test(baseUrl) && !/^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$/.test(baseUrl)) {
    throw new Error("DEVELOPMENT_API_CONFIGURATION_INVALID");
  }
  return { baseUrl, appId: account.miniProgram.appId, envVersion };
}

function productionOrigin(value) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error("PRODUCTION_API_CONFIGURATION_REQUIRED");
  }
  if (value.length > 268 || /[\s\u0000-\u001f\u007f-\u009f\\]/.test(value)) {
    throw new Error("PRODUCTION_API_CONFIGURATION_INVALID");
  }
  const authority = /^https:\/\/([a-z0-9.-]+)(?::([0-9]{1,5}))?\/?$/i.exec(value);
  if (!authority) throw new Error("PRODUCTION_API_CONFIGURATION_INVALID");
  const hostname = authority[1].toLowerCase();
  const port = authority[2] === undefined ? 443 : Number(authority[2]);
  const reserved = hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local") ||
    hostname.endsWith(".test") || hostname.endsWith(".example") || hostname.endsWith(".invalid") ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
  if (port < 1 || port > 65535 || reserved ||
      !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(hostname)) {
    throw new Error("PRODUCTION_API_CONFIGURATION_INVALID");
  }
  return value.slice(0, 8).toLowerCase() + hostname + (port === 443 ? "" : ":" + port);
}

function publicRequest(path, options = {}) {
  return send(path, options, null);
}

function request(path, options = {}) {
  const authenticatedSession = session.requireSession();
  return send(path, options, capture(authenticatedSession), authenticatedSession.purpose);
}

function requestForPurpose(path, purpose, options = {}) {
  if (purpose !== "sharing" && purpose !== "privacy_rights" && purpose !== "age_transformation" &&
      purpose !== "commerce" && purpose !== "notifications" && purpose !== "customer_support") {
    return Promise.reject(new Error("UNSUPPORTED_EXPLICIT_PURPOSE"));
  }
  return boundRequestForPurpose(purpose)(path, options);
}

function boundRequestForPurpose(purpose) {
  if (!["sharing", "privacy_rights", "age_transformation", "commerce", "notifications", "customer_support"].includes(purpose)) {
    throw new Error("UNSUPPORTED_EXPLICIT_PURPOSE");
  }
  const binding = capture(session.requireSession());
  return (path, options = {}) => send(path, options, binding, purpose);
}

function capture(value) {
  return { session: value, accessToken: value.accessToken, actorId: value.actorId, tenantId: value.tenantId };
}

function assertCurrent(binding) {
  if (!binding) return;
  const current = session.requireSession();
  if (current !== binding.session || current.accessToken !== binding.accessToken || current.actorId !== binding.actorId || current.tenantId !== binding.tenantId) {
    throw new Error("SESSION_CHANGED");
  }
}

function send(path, options, binding, authenticatedPurpose) {
  assertCurrent(binding);
  const accessToken = binding && binding.accessToken;
  if (!/^\/[A-Za-z0-9/_?&=.%:-]*$/.test(path) || path.includes("..")) return Promise.reject(new Error("INVALID_API_PATH"));
  const config = configuration();
  const callerHeaders = safeCallerHeaders(options.headers || {});
  return new Promise((resolve, reject) => {
    wx.request({
      url: `${config.baseUrl}${path}`,
      method: options.method || "POST",
      data: options.data,
      timeout: options.timeout || 15000,
      header: {
        Accept: "application/json",
        ...(options.data === undefined ? {} : { "Content-Type": "application/json" }),
        ...callerHeaders,
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
        ...(accessToken ? { "X-Purpose": authenticatedPurpose } : {}),
      },
      success(response) {
        try { assertCurrent(binding); } catch (error) { reject(error); return; }
        if (response.statusCode < 200 || response.statusCode >= 300) {
          const code = response.data && response.data.error && typeof response.data.error.code === "string"
            ? response.data.error.code
            : `HTTP_${response.statusCode}`;
          if (response.statusCode === 401 && binding) session.clear();
          reject(new Error(code));
          return;
        }
        resolve(response.data);
      },
      fail(error) {
        try { assertCurrent(binding); } catch (sessionError) { reject(sessionError); return; }
        const message = typeof error?.errMsg === "string" ? error.errMsg.toLowerCase() : "";
        const code = message.includes("not in domain list") ? "NETWORK_DOMAIN_NOT_ENROLLED"
          : ["ssl", "tls", "certificate", "证书"].some(part => message.includes(part)) ? "NETWORK_TLS_FAILED"
          : message.includes("timeout") || message.includes("timed out") ? "NETWORK_TIMEOUT"
          : "NETWORK_UNAVAILABLE";
        reject(new Error(code));
      },
    });
  });
}

function safeCallerHeaders(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("INVALID_API_HEADERS");
  const result = {};
  for (const [name, headerValue] of Object.entries(value)) {
    const normalized = name.toLowerCase();
    if (["authorization", "x-purpose", "host", "cookie", "origin"].includes(normalized) || normalized.startsWith("x-ltm-")) {
      throw new Error("PROTECTED_API_HEADER");
    }
    if (!/^[A-Za-z0-9-]{1,64}$/.test(name) || typeof headerValue !== "string" ||
        headerValue.length < 1 || headerValue.length > 8192 || /[\u0000-\u001f\u007f]/.test(headerValue)) {
      throw new Error("INVALID_API_HEADERS");
    }
    result[name] = headerValue;
  }
  return result;
}

function nativeIdempotencyKey(prefix) {
  return new Promise((resolve, reject) => {
    if (typeof wx.getRandomValues !== "function") {
      reject(new Error("SECURE_RANDOM_UNAVAILABLE")); return;
    }
    let settled = false;
    const finish = (error, suffix) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(`${prefix}-${Date.now()}-${suffix}`);
    };
    const timer = setTimeout(() => finish(new Error("SECURE_RANDOM_TIMEOUT")), 10000);
    try {
      wx.getRandomValues({
        length: 16,
        success(result) {
          if (settled) return;
          let suffix;
          try {
            const buffer = result.randomValues;
            const size = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(buffer);
            if (size !== 16) throw new Error("INVALID_RANDOM_LENGTH");
            const bytes = new Uint8Array(ArrayBuffer.prototype.slice.call(buffer, 0));
            suffix = Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
          } catch (cause) {
            finish(new Error("SECURE_RANDOM_INVALID", { cause })); return;
          }
          finish(null, suffix);
        },
        fail(cause) { finish(new Error("SECURE_RANDOM_FAILED", { cause })); },
      });
    } catch (cause) {
      finish(new Error("SECURE_RANDOM_FAILED", { cause }));
    }
  });
}

function idempotencyKey(prefix, options = {}) {
  if (options.native === true) return nativeIdempotencyKey(prefix);
  const random = new Uint8Array(16);
  wx.getRandomValues(random);
  const suffix = Array.from(random, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${prefix}-${Date.now()}-${suffix}`;
}

module.exports = { configuration, productionOrigin, publicRequest, request, requestForPurpose, boundRequestForPurpose, idempotencyKey };
