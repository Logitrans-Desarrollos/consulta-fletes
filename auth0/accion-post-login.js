/**
 * Auth0 Action · Flujo "Login" (Actions → Library → Create Action → Login / Post Login)
 *
 * 1. Bloquea el ingreso de cualquier persona sin rol asignado
 *    (aunque alguien lograra crear una cuenta, no entra).
 * 2. Agrega correo y nombre al token de acceso, para que el Worker
 *    registre quién hace cada consulta en los indicadores.
 */
exports.onExecutePostLogin = async (event, api) => {
  const roles = (event.authorization && event.authorization.roles) || [];
  if (!roles.length) {
    api.access.deny('Su correo no tiene acceso a Consulta de Fletes. Pida acceso al administrador.');
    return;
  }
  const ns = 'https://consulta-fletes/';
  const email = event.user.email || '';
  const meta = event.user.user_metadata || {};
  const name = meta.nombre || (event.user.name && event.user.name !== email ? event.user.name : '') || email;
  api.accessToken.setCustomClaim(ns + 'email', email);
  api.accessToken.setCustomClaim(ns + 'name', name);
  api.idToken.setCustomClaim(ns + 'name', name);
};
