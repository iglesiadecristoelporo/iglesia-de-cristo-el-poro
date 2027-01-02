export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // Las rutas administrativas se mantienen cerradas hasta completar
    // la autenticación TOTP y las pruebas de seguridad.
    if (path === "/admin" || path.startsWith("/admin/")) {
      return new Response(
        "Panel administrativo en preparación. El acceso aún no está habilitado.",
        {
          status: 404,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store"
          }
        }
      );
    }

    if (path === "/api/admin" || path.startsWith("/api/admin/")) {
      return new Response(
        JSON.stringify({ error: "Servicio administrativo en preparación." }),
        {
          status: 404,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store"
          }
        }
      );
    }

    return env.ASSETS.fetch(request);
  }
};
