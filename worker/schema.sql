-- Registro de uso de Consulta de Fletes (Cloudflare D1)
CREATE TABLE IF NOT EXISTS eventos (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  t       TEXT NOT NULL,   -- fecha y hora ISO (la pone el Worker)
  e       TEXT NOT NULL,   -- ingreso | reingreso | consulta | sin_resultado | salida
  sub     TEXT,            -- id del usuario en Auth0
  email   TEXT,
  nombre  TEXT,
  perfil  TEXT,
  datos   TEXT             -- JSON con el detalle de la consulta
);
CREATE INDEX IF NOT EXISTS idx_eventos_t ON eventos (t);

-- Asistente por voz: frase normalizada + catálogo → filtros (el Worker también la crea si no existe)
CREATE TABLE IF NOT EXISTS asistente_cache (
  k  TEXT PRIMARY KEY,     -- SHA-256 de (frase normalizada + catálogo)
  r  TEXT NOT NULL,        -- JSON con los filtros
  t  TEXT NOT NULL         -- fecha ISO
);
