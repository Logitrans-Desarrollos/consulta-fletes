/**
 * Auth0 Action · Flujo "Login" (Actions → Library → Create Action → Login / Post Login)
 * UNA sola Action para todo el tenant: Consulta de Fletes y Control Tower MP.
 * Reemplaza a la Action "Acceso Fletes" (no deje las dos en el flujo).
 *
 * 1. Niega el ingreso a quien no tenga un rol de la página a la que entra.
 *    Ejemplo: alguien con rol de fletes no entra a la Control Tower MP, y al revés.
 * 2. Niega el ingreso si la página lo desactivó (app_metadata.bloqueo_<app> = true).
 *    Así desactivar en una página no afecta la otra (el bloqueo general de Auth0 sí afectaría ambas).
 *    La Action también corre al renovar la sesión, así que un cambio aplica en máximo 1 hora.
 * 3. Agrega correo y nombre al token de acceso, para que cada Worker sepa quién hace cada cosa.
 *
 * Secrets de la Action (pestaña 🔑 Secrets):
 *   CLIENT_FLETES   Client ID de la aplicación "Consulta de Fletes"
 *   CLIENT_MP       Client ID de la aplicación "Control Tower MP"
 */
exports.onExecutePostLogin = async (event, api) => {
  const APPS = {
    [event.secrets.CLIENT_FLETES]: { clave: 'fletes', nombre: 'Consulta de Fletes', roles: ['Consulta', 'Profesional', 'Administrador'] },
    [event.secrets.CLIENT_MP]: { clave: 'mp', nombre: 'Control Tower MP', roles: ['MP Consulta', 'MP Administrador'] },
  };
  const app = APPS[event.client && event.client.client_id];
  const roles = (event.authorization && event.authorization.roles) || [];
  const am = event.user.app_metadata || {};

  if (!app) {
    // Aplicación no registrada aquí: solo se exige tener algún rol.
    if (!roles.length) { api.access.deny('Su correo no tiene acceso. Pida acceso al administrador.'); return; }
  } else {
    if (!roles.some(r => app.roles.includes(r))) {
      api.access.deny(`Su correo no tiene acceso a ${app.nombre}. Pida acceso al administrador.`);
      return;
    }
    if (am['bloqueo_' + app.clave] === true) {
      api.access.deny(`Su acceso a ${app.nombre} está desactivado. Consulte con el administrador.`);
      return;
    }
  }

  const ns = 'https://consulta-fletes/';   // espacio de nombres que leen los dos Workers
  const email = event.user.email || '';
  const meta = event.user.user_metadata || {};
  const name = meta.nombre || (event.user.name && event.user.name !== email ? event.user.name : '') || email;
  api.accessToken.setCustomClaim(ns + 'email', email);
  api.accessToken.setCustomClaim(ns + 'name', name);
  api.idToken.setCustomClaim(ns + 'name', name);
};
