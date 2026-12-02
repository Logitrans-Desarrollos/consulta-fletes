# Despliegue V2 · Auth0 + Cloudflare (capa gratuita)

Esta guía se hace **una sola vez**. Los pasos 1 y 2 no afectan la página actual; el cambio real ocurre en los pasos 3 a 6, que conviene hacer seguidos el mismo día (antes de la corrida de Databricks de las 06:03).

| Paso | Dónde | Tiempo |
|---|---|---|
| 1. Auth0 | auth0.com | 25 min |
| 2. Cloudflare Worker + D1 | dash.cloudflare.com | 15 min |
| 3. Clave de datos nueva | Equipo local + Databricks + Cloudflare | 10 min |
| 4. config.json | Este repo | 2 min |
| 5. Limpieza del historial y publicación | Este repo (force push) | 5 min |
| 6. Repo público + Pages + pruebas | github.com | 10 min |
| 7. Cierre de seguridad | GitHub, Databricks, equipos | 10 min |

---

## 1. Auth0

Cree una cuenta en <https://auth0.com> (plan **Free**). Tenant sugerido: `logitrans-fletes`, región **US**. El dominio queda como `logitrans-fletes.us.auth0.com`.

### 1.1 API (lo que valida el Worker)
**Applications → APIs → Create API**
- Name: `API Consulta Fletes`
- Identifier: `https://api.consulta-fletes` (no se puede cambiar después)
- Signing algorithm: **RS256**

En la API creada:
- **Settings**: *Maximum Access Token Lifetime* = `3600`. *Allow Offline Access* = **On**.
- **Settings → RBAC Settings**: *Enable RBAC* = **On** · *Add Permissions in the Access Token* = **On**.
- **Permissions**: agregue `read:fletes`, `read:indicadores`, `admin:usuarios`.

### 1.2 Aplicación (la página)
**Applications → Applications → Create Application** → `Consulta de Fletes` → **Single Page Web Applications**.

En **Settings**:
- Allowed Callback URLs: `https://logitrans-desarrollos.github.io/consulta-fletes/`
- Allowed Logout URLs: `https://logitrans-desarrollos.github.io/consulta-fletes/`
- Allowed Web Origins: `https://logitrans-desarrollos.github.io`
- **Refresh Token Rotation**: *Allow Refresh Token Rotation* = **On**
- **Refresh Token Expiration**: *Absolute Expiration* = **On**, `86400` s (24 horas: la sesión se guarda 24 h desde el ingreso) · *Inactivity Expiration* = **On**, `86400` s
- **Advanced Settings → Grant Types**: deje solo **Authorization Code** y **Refresh Token**.

Copie el **Client ID** (lo usa el paso 4).

### 1.3 Ingreso por correo + código (sin contraseñas)
**Authentication → Passwordless → Email** → activar.
- *OTP Expiry*: `300` · *OTP Length*: `6`
- **Disable Sign Ups = On** ← importante: nadie se puede registrar solo.
- Pestaña *Applications*: active **Consulta de Fletes**.

En **Applications → Consulta de Fletes → Connections**: deje **solo `email`** activo (apague *Username-Password-Authentication* y *google-oauth2*).

**Authentication → Authentication Profile**: elija **Identifier First** (necesario para el ingreso con código en la pantalla de Auth0).

### 1.4 Perfiles (roles)
**User Management → Roles → Create Role**:

| Rol | Permisos (pestaña *Permissions* → API Consulta Fletes) |
|---|---|
| `Consulta` | `read:fletes` |
| `Profesional` | `read:fletes`, `read:indicadores` |
| `Administrador` | `read:fletes`, `read:indicadores`, `admin:usuarios` |

### 1.5 Action (bloquea a quien no tenga rol y agrega correo y nombre al token)
**Actions → Library → Create Action → Build from scratch** → Name `Acceso Fletes`, Trigger **Login / Post Login**.
Pegue el contenido de [`auth0/accion-post-login.js`](auth0/accion-post-login.js) → **Deploy**.
Luego **Actions → Triggers → post-login** → arrastre `Acceso Fletes` al flujo → **Apply**.

### 1.6 Protección
**Security → Attack Protection**: confirme que *Brute-force Protection* está **On** (viene activo).

### 1.7 Primer usuario (usted)
**User Management → Users → Create User** → Connection **email** → su correo.
En el usuario: pestaña **Roles → Assign Roles → Administrador**. En *Details → user_metadata*: `{"nombre": "Su Nombre"}` → Save.

---

## 2. Cloudflare (Worker + D1)

Cree una cuenta en <https://dash.cloudflare.com> (plan **Free**). No necesita dominio propio.

### 2.1 Base de datos de indicadores
**Storage & Databases → D1 SQL Database → Create** → nombre `fletes-eventos`.
En la base → **Console** → pegue [`worker/schema.sql`](worker/schema.sql) → **Execute**.

### 2.2 Worker
**Compute (Workers) → Workers & Pages → Create → Start with Hello World** → nombre `consulta-fletes-api` → **Deploy**.
Luego **Edit code** → borre todo → pegue [`worker/src/index.js`](worker/src/index.js) → **Deploy**.

En el Worker → **Settings**:
- **Bindings → Add → D1 database**: Variable name `DB` → `fletes-eventos`.
- **Variables and Secrets → Add** (tipo *Text*):

| Nombre | Valor |
|---|---|
| `AUTH0_DOMAIN` | `logitrans-fletes.us.auth0.com` (el suyo, sin `https://`) |
| `AUTH0_AUDIENCE` | `https://api.consulta-fletes` |
| `ALLOWED_ORIGINS` | `https://logitrans-desarrollos.github.io` |
| `DATA_REPO` | `Logitrans-Desarrollos/consulta-fletes` |
| `DATA_BRANCH` | `main` |
| `DATA_PATH` | `data/fletes.enc.json` |

- `DATA_KEY` (tipo **Secret**) se agrega en el paso 3.
- `GITHUB_TOKEN` (Secret) **solo** si decide dejar el repo privado: token *fine-grained* con *Contents: Read-only* sobre este repo. (Con repo privado, GitHub Pages gratis no publica la página; tendría que alojarla en otro lado.)
- **Observability → Workers Logs**: On (para diagnosticar errores).

Copie la URL del Worker: `https://consulta-fletes-api.<su-subdominio>.workers.dev`. Al abrir `…/api/salud` debe responder `{"ok":true}`.

> Con línea de comandos (opcional, requiere Node.js): complete `worker/wrangler.toml` y use `npx wrangler deploy` y `npx wrangler secret put DATA_KEY`.

---

## 3. Clave de datos nueva

La clave actual quedó guardada en los navegadores de quienes marcaron "Recordar" y dentro de los accesos de la V1. Se reemplaza por una nueva que **solo** tendrán Databricks y el Worker.

En una terminal, dentro de esta carpeta del repo (requiere `pip install cryptography`):

```powershell
python tools/clave.py nueva
```

Copie la clave que imprime (no la guarde en archivos, correos ni chats) y péguela en:

1. **Cloudflare** → Worker → Settings → Variables and Secrets → Add → tipo **Secret** → `DATA_KEY`.
2. **Databricks**:
   ```bash
   databricks secrets put-secret fletes clave_datos
   ```
3. Vuelva a cifrar el archivo actual (pide la clave vieja de `CLAVE_DATOS.txt` y la nueva):
   ```powershell
   python tools/clave.py recifrar data/fletes.enc.json
   ```

El notebook de Databricks no cambia: sigue cifrando igual, ahora con el secret nuevo.

---

## 4. config.json

Reemplace los tres valores `REEMPLAZAR` en [`config.json`](config.json): dominio de Auth0, Client ID de la aplicación y URL del Worker. Ninguno es secreto.

---

## 5. Limpieza del historial y publicación

Esto reescribe la historia de `main` (force push). Antes de hacerlo hay un respaldo completo en `V1/consulta-fletes-historial-completo.bundle`.

Se eliminan de **todo** el historial:
- `data/usuarios.json` y `data/directorio.enc.json` (accesos V1, atacables con fuerza bruta del PIN)
- todas las versiones viejas de `data/fletes.enc.json` (cifradas con la clave vieja)
- `consulta-fletes/` y `localidad_1000164.html` (versión anterior con accesos embebidos)
- el correo personal en autor y committer (queda `Logitrans-Desarrollos@users.noreply.github.com`)

Luego se publica la V2 con el `fletes.enc.json` recifrado del paso 3.

Para que los commits futuros de Databricks tampoco expongan el correo: GitHub → **Settings → Emails → Keep my email addresses private** = On.

---

## 6. Repo público, Pages y pruebas

1. GitHub → repo → **Settings → General → Danger Zone → Change visibility → Public**.
2. **Settings → Pages**: *Deploy from a branch* → `main` / `(root)`.
3. Abra `https://logitrans-desarrollos.github.io/consulta-fletes/` → **Ingresar con mi correo** → código → debe ver las tarifas.
4. Cree un usuario de prueba con rol `Consulta` y confirme que **no** ve Tarifas ni Indicadores.
5. Pruebe con un correo **sin** rol: Auth0 debe negar el ingreso.

---

## 7. Cierre de seguridad

- **Tokens de GitHub de la V1**: la pestaña Usuarios de la V1 guardaba un token con permiso de escritura en el navegador del administrador. Revóquelo en GitHub → Settings → Developer settings → Personal access tokens. Si era el mismo de Databricks, cree uno nuevo para Databricks (*Contents: Read and write*, solo este repo) y actualice su secret.
- Borre las copias de `CLAVE_DATOS.txt` (la clave vieja ya no sirve para nada nuevo).
- Pida a las personas de la V1 que cierren la página vieja: la V2 borra automáticamente lo que la V1 había guardado en el navegador al abrirse.
- (Opcional) Si quiere certeza de que GitHub no conserve en caché los commits viejos, abra un caso en <https://support.github.com> pidiendo *remove cached views / unreferenced objects* del repo.
