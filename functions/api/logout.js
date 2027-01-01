// Cierra la sesión borrando la cookie del administrador
export async function onRequestPost() {
  const headers = new Headers({ "Cache-Control": "no-store" });

  // Una cookie solo se borra con la misma ruta con la que se creó
  for (const ruta of ["/", "/api", "/admin"]) {
    headers.append(
      "Set-Cookie",
      "educapro_admin=; Path=" + ruta + "; Max-Age=0; HttpOnly; Secure; SameSite=Strict"
    );
  }

  return new Response(null, { status: 204, headers });
}