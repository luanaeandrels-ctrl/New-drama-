const FIREBASE_PROJECT_ID = "new-drama-e729b";
const MAX_UPLOAD_BYTES = 25 * 1024 * 1024;
const JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const ALLOWED_TYPES = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp",
  "image/gif": "gif",
  "image/avif": "avif",
  "image/heic": "heic",
  "image/heif": "heif",
  "video/mp4": "mp4",
  "video/webm": "webm",
  "video/quicktime": "mov"
};

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Range",
    "Access-Control-Expose-Headers": "Accept-Ranges, Content-Length, Content-Range, ETag",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(), ...extra }
  });
}

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function verifyFirebaseToken(request) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) throw new Error("Faça login novamente para enviar mídia.");

  const parts = match[1].split(".");
  if (parts.length !== 3) throw new Error("Token de autenticação inválido.");

  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1])));
  } catch {
    throw new Error("Token de autenticação inválido.");
  }

  const now = Math.floor(Date.now() / 1000);
  if (header.alg !== "RS256" || !header.kid) throw new Error("Assinatura de autenticação inválida.");
  if (payload.aud !== FIREBASE_PROJECT_ID ||
      payload.iss !== "https://securetoken.google.com/" + FIREBASE_PROJECT_ID ||
      !payload.sub || payload.sub.length > 128 ||
      !payload.exp || payload.exp <= now ||
      !payload.iat || payload.iat > now + 300) {
    throw new Error("Sessão inválida ou expirada. Entre novamente no SherBluss.");
  }

  const jwksResponse = await fetch(JWKS_URL, { cf: { cacheTtl: 3600, cacheEverything: true } });
  if (!jwksResponse.ok) throw new Error("Não foi possível validar a sessão do Firebase.");
  const jwks = await jwksResponse.json();
  const jwk = (jwks.keys || []).find(key => key.kid === header.kid);
  if (!jwk) throw new Error("Chave de autenticação não encontrada. Tente novamente.");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const signingInput = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const signature = decodeBase64Url(parts[2]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, signingInput);
  if (!valid) throw new Error("Token de autenticação não autorizado.");

  return payload;
}

function safeKeyFromPath(pathname) {
  const match = pathname.match(/^\/media\/([a-f0-9-]{36}\.(?:jpg|png|webp|gif|avif|heic|heif|mp4|webm|mov))$/i);
  return match ? match[1] : null;
}

async function serveObject(request, env, key) {
  const rangeHeader = request.headers.get("Range");
  let object;
  let status = 200;
  let contentRange = "";
  let responseLength = null;

  if (request.method === "HEAD") {
    const head = await env.MEDIA_BUCKET.head(key);
    if (!head) return new Response("Not found", { status: 404, headers: corsHeaders() });
    const headers = new Headers(corsHeaders());
    head.writeHttpMetadata(headers);
    headers.set("Accept-Ranges", "bytes");
    headers.set("Cache-Control", "public, max-age=31536000, immutable");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("ETag", head.httpEtag);
    headers.set("Content-Length", String(head.size));
    return new Response(null, { status: 200, headers });
  }

  if (rangeHeader) {
    const match = rangeHeader.match(/^bytes=(\d*)-(\d*)$/);
    if (!match) return new Response("Invalid Range", { status: 416, headers: corsHeaders() });

    const head = await env.MEDIA_BUCKET.head(key);
    if (!head) return new Response("Not found", { status: 404, headers: corsHeaders() });

    const size = head.size;
    let start = match[1] ? Number(match[1]) : null;
    let end = match[2] ? Number(match[2]) : null;
    if (start === null) {
      const suffix = end;
      if (!suffix || suffix <= 0) return new Response("Invalid Range", { status: 416, headers: corsHeaders() });
      start = Math.max(0, size - suffix);
      end = size - 1;
    } else {
      if (end === null || end >= size) end = size - 1;
    }
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start >= size || end < start) {
      return new Response("Range Not Satisfiable", {
        status: 416,
        headers: { ...corsHeaders(), "Content-Range": "bytes */" + size }
      });
    }
    const length = end - start + 1;
    responseLength = length;
    object = await env.MEDIA_BUCKET.get(key, { range: { offset: start, length } });
    if (!object) return new Response("Not found", { status: 404, headers: corsHeaders() });
    status = 206;
    contentRange = "bytes " + start + "-" + end + "/" + size;
  } else {
    object = await env.MEDIA_BUCKET.get(key);
    if (!object) return new Response("Not found", { status: 404, headers: corsHeaders() });
  }

  const headers = new Headers(corsHeaders());
  object.writeHttpMetadata(headers);
  headers.set("Accept-Ranges", "bytes");
  headers.set("Cache-Control", "public, max-age=31536000, immutable");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("ETag", object.httpEtag);
  if (contentRange) headers.set("Content-Range", contentRange);
  if (responseLength !== null) headers.set("Content-Length", String(responseLength));
  return new Response(object.body, { status, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });

    if (url.pathname === "/health" && request.method === "GET") {
      return json({ ok: true, service: "sherbluss-media" });
    }

    if (url.pathname === "/upload" && request.method === "POST") {
      let user;
      try {
        user = await verifyFirebaseToken(request);
      } catch (error) {
        return json({ error: error.message || "Não autorizado." }, 401);
      }

      const contentType = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
      const extension = ALLOWED_TYPES[contentType];
      if (!extension) return json({ error: "Formato não suportado. Use uma imagem comum ou vídeo MP4, WebM ou MOV." }, 415);

      const declaredLength = Number(request.headers.get("Content-Length") || 0);
      if (declaredLength > MAX_UPLOAD_BYTES) return json({ error: "O arquivo ultrapassa o limite de 25 MB." }, 413);

      let bytes;
      try {
        bytes = await request.arrayBuffer();
      } catch {
        return json({ error: "Não foi possível ler o arquivo enviado." }, 400);
      }
      if (!bytes.byteLength) return json({ error: "O arquivo está vazio." }, 400);
      if (bytes.byteLength > MAX_UPLOAD_BYTES) return json({ error: "O arquivo ultrapassa o limite de 25 MB." }, 413);

      const key = crypto.randomUUID() + "." + extension;
      try {
        await env.MEDIA_BUCKET.put(key, bytes, {
          httpMetadata: { contentType, cacheControl: "public, max-age=31536000, immutable" },
          customMetadata: { ownerUid: user.sub, uploadedAt: new Date().toISOString() }
        });
      } catch (error) {
        return json({ error: "Falha ao salvar a mídia no armazenamento. " + (error.message || "") }, 500);
      }

      return json({
        url: url.origin + "/media/" + key,
        type: contentType.startsWith("video/") ? "video" : "image"
      }, 201);
    }

    if (url.pathname.startsWith("/media/") && (request.method === "GET" || request.method === "HEAD")) {
      const key = safeKeyFromPath(url.pathname);
      if (!key) return new Response("Not found", { status: 404, headers: corsHeaders() });
      return serveObject(request, env, key);
    }

    return json({ error: "Endpoint não encontrado." }, 404);
  }
};
