function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function base64UrlToBytes(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function verificarSesion(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const token = cookie
    .split(";")
    .map((item) => item.trim())
    .find((item) => item.startsWith("educapro_admin="))
    ?.slice("educapro_admin=".length);

  if (!token || !env.ADMIN_SESSION_SECRET) return false;

  const partes = token.split(".");
  if (partes.length !== 2) return false;

  const [payload, firma] = partes;

  try {
    const clave = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(env.ADMIN_SESSION_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );

    const firmaBytes = new Uint8Array(
      await crypto.subtle.sign(
        "HMAC",
        clave,
        new TextEncoder().encode(payload)
      )
    );

    const firmaEsperada = btoa(
      String.fromCharCode(...firmaBytes)
    )
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

    if (firma !== firmaEsperada) return false;

    const datos = JSON.parse(
      new TextDecoder().decode(base64UrlToBytes(payload))
    );

    if (!datos.exp || Date.now() >= Number(datos.exp) * 1000) {
      return false;
    }

    return true;
  } catch {
    return false;
  }
}

export async function onRequest(context) {
  const { request, env } = context;

  if (request.method !== "POST") {
    return json({ ok: false, mensaje: "Método no permitido." }, 405);
  }

  if (!(await verificarSesion(request, env))) {
    return json({ ok: false, mensaje: "Sesión no válida." }, 401);
  }

  let solicitud;

  try {
    solicitud = await request.json();
  } catch {
    return json({ ok: false, mensaje: "Solicitud JSON inválida." }, 400);
  }

  const accion = solicitud?.accion;
  const esResumen = accion === "obtenerResumen";
  const esPago =
    accion === "registrarPago" &&
    solicitud.datos &&
    typeof solicitud.datos === "object";
  const esBusqueda =
    accion === "buscarAlumno" &&
    /^[0-9A-Z]{8,12}$/.test(solicitud.datos?.dni || "");

  const esMes =
    (accion === "ingresosMes" || accion === "egresosMes") &&
    /^[0-9]{4}-[0-9]{2}$/.test(solicitud.datos?.mes || "");

  const esBalance = accion === "balanceMensual";

  if (!esResumen && !esPago && !esBusqueda && !esMes && !esBalance) {
    return json({ ok: false, mensaje: "Datos de solicitud inválidos." }, 400);
  }

  // Las consultas usan el script de solo lectura; los pagos, el de siempre
  const url = !esPago ? env.RESUMEN_API_URL : env.FINANZAS_API_URL;
  const secreto = !esPago ? env.RESUMEN_SECRET : env.FINANZAS_API_SECRET;

  if (!url || !secreto) {
    return json({
      ok: false,
      mensaje: "Falta configurar la conexión financiera."
    }, 500);
  }

  try {
    const respuestaGoogle = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        secreto,
        accion,
        datos: esResumen || esBalance ? {} : solicitud.datos
      })
    });

    const resultado = await respuestaGoogle.json();

    if (!resultado.ok) {
      return json({
        ok: false,
        mensaje: resultado.mensaje || "No se pudo completar la solicitud."
      }, 400);
    }

    return json(resultado);
  } catch {
    return json({
      ok: false,
      mensaje: "No se pudo conectar con Google Apps Script."
    }, 500);
  }
}