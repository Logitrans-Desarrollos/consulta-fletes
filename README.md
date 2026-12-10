# Consulta de Fletes Logitrans · V2

Página estática (GitHub Pages) para consultar tarifas de flete. Ingreso con **correo + código** (Auth0) para personas internas y externas. Las tarifas las entrega un **Worker de Cloudflare** solo a usuarios autorizados.

Todo corre en capa gratuita: GitHub Pages, Auth0 Free, Cloudflare Workers Free y D1.

Primera instalación: **[DESPLIEGUE.md](DESPLIEGUE.md)**.

---

## 1. Cómo funciona

```
Databricks ──cifra con DATA_KEY──▶ GitHub: data/fletes.enc.json (público, cifrado)
                                                │
Persona ──correo + código──▶ Auth0 ──token──▶ Página (GitHub Pages)
                                                │  token
                                                ▼
                                     Worker de Cloudflare
                                     1. valida el token (firma, emisor, audiencia, vencimiento, permiso)
                                     2. lee fletes.enc.json de GitHub y lo descifra con DATA_KEY
                                     3. entrega las tarifas · guarda los indicadores en D1
```

- **La clave de datos no está en el repo ni llega al navegador.** Solo la tienen el secret de Databricks y el secret `DATA_KEY` del Worker. Es aleatoria (256 bits): no se puede adivinar, así que el archivo cifrado puede estar público.
- **No hay contraseñas ni PIN.** Auth0 envía un código de un solo uso al correo y bloquea ataques de fuerza bruta.
- **Nadie se registra solo.** El registro está desactivado y una Action de Auth0 niega el ingreso a quien no tenga rol.
- **Permisos en el servidor.** El Worker exige `read:fletes` para las tarifas y `read:indicadores` para los indicadores. Ocultar pestañas en la página es solo comodidad.
- **Los indicadores no se pueden falsificar.** Quién hizo cada consulta sale del token, no de lo que envía el navegador.

## 2. Estructura

```
/                         raíz del repo = raíz del sitio (GitHub Pages)
├── index.html            página (diseño)
├── app.js                lógica de la página (ingreso Auth0, asistente, tabla, indicadores)
├── config.json           dominio/cliente de Auth0 y URL del Worker (nada secreto)
├── data/
│   ├── fletes.enc.json   tarifas cifradas · las publica Databricks
│   └── SICETAC_consolidado.xlsx   referencia pública del Ministerio de Transporte
├── worker/
│   ├── src/index.js      Worker de Cloudflare (sin dependencias)
│   ├── schema.sql        tabla de indicadores (D1)
│   └── wrangler.toml     solo para desplegar por línea de comandos
├── auth0/accion-post-login.js   Action de Auth0
├── tools/clave.py        generar, probar y cambiar la clave de datos
├── DESPLIEGUE.md         guía de instalación
├── robots.txt · sw.js · .nojekyll
└── README.md
```

## 3. Perfiles

| Perfil (rol en Auth0) | Asistente | Tarifas | Indicadores | Pestaña Usuarios |
|---|:-:|:-:|:-:|:-:|
| **Administrador** | ✔ | ✔ | ✔ | ✔ |
| **Profesional** | ✔ | ✔ | ✔ | — |
| **Consulta** | ✔ | — | — | — |

## 4. Operación diaria

Todo se hace en la pestaña **Usuarios** de la página (solo la ve el Administrador). Los cambios se guardan directo en Auth0 a través del Worker; no hay que publicar nada en GitHub.

### Agregar una persona (interna o externa)
**Agregar persona** → correo, nombre y perfil (Consulta o Profesional) → **Agregar**.
Avísele la dirección de la página: entra con **Ingresar con mi correo** y el código que le llega. No hay contraseña que entregar.

### Agregar varias personas
**Carga masiva** → copie desde Excel tres columnas (**correo · nombre · perfil**) y péguelas. Si una fila no trae perfil se usa el de "Perfil por defecto". Las líneas sin correo válido se omiten y los correos que ya existen se actualizan.

### Cambiar perfil, nombre, bloquear o eliminar
En la tabla **Personas**: el selector de perfil cambia Consulta ↔ Profesional; los botones **Nombre**, **Bloquear/Desbloquear** y **Eliminar** hacen lo que dicen. Un cambio de perfil o un bloqueo aplica en el siguiente ingreso de la persona (máximo 1 hora). Ya no hace falta cambiar la clave de datos para retirar a alguien.

### Auth0 compartido con la Control Tower MP
El mismo Auth0 da acceso a la **Control Tower MP · Compras**. Una persona puede tener roles de las dos páginas y entra con el mismo correo.
- La pestaña **Usuarios** solo muestra personas con un rol de fletes.
- **Bloquear** niega el ingreso solo a fletes (marca `app_metadata.bloqueo_fletes`); no afecta la Control Tower.
- **Eliminar** a alguien que también usa la Control Tower solo le quita los roles de fletes.
- La Action del flujo de ingreso es una sola para las dos páginas: [`auth0/accion-post-login.js`](auth0/accion-post-login.js). Necesita los secrets `CLIENT_FLETES` y `CLIENT_MP` (Client ID de cada aplicación).

### Administradores
Desde la página **no** se puede crear, modificar ni eliminar a un Administrador. Ese rol solo se asigna en el panel de Auth0 (**User Management → Roles → Administrador → Add Users**).

### Si la pestaña Usuarios muestra "La gestión de usuarios no está configurada"
Falta el secret `AUTH0_MGMT_CLIENT_SECRET` en el Worker (Client Secret de la app "Worker Fletes (gestion usuarios)" en Auth0).

### Actualización de tarifas
Igual que antes: el notebook de Databricks cifra el Excel con el secret `fletes/clave_datos` y lo sube a `data/fletes.enc.json`. El Worker toma la versión nueva en unos 2–5 minutos.

### Cambiar la clave de datos (por ejemplo, una vez al año)
```powershell
python tools/clave.py nueva
```
Ponga la clave nueva en Databricks (`fletes/clave_datos`) y en Cloudflare (`DATA_KEY`), y vuelva a cifrar el archivo actual:
```powershell
python tools/clave.py recifrar data/fletes.enc.json
```

## 5. Límites de la capa gratuita (holgados para este uso)

| Servicio | Límite gratis |
|---|---|
| Auth0 Free | 25.000 usuarios activos al mes |
| Cloudflare Workers | 100.000 peticiones al día |
| Cloudflare D1 | 5 GB · 100.000 escrituras y 5 millones de lecturas al día |
| GitHub Pages | Repo público |

## 6. Solución de problemas

| Síntoma | Causa probable | Qué hacer |
|---|---|---|
| "La página aún no está configurada" | `config.json` con valores `REEMPLAZAR` | DESPLIEGUE.md, paso 4 |
| Auth0 dice *Callback URL mismatch* | URL de la página distinta en la aplicación de Auth0 | Revisar *Allowed Callback URLs* (con `/` final) |
| "Su correo no tiene acceso…" | Usuario sin rol | Asignar rol en Auth0 |
| "Su usuario no tiene acceso a las tarifas" | Rol sin permiso `read:fletes` o RBAC apagado en la API | DESPLIEGUE.md 1.1 y 1.4 |
| "Ingresó, pero no se pudieron abrir las tarifas: Error interno" | `DATA_KEY` distinta a la de Databricks, o `DATA_REPO` mal escrito | Revisar en Cloudflare → Worker → Logs; probar con `python tools/clave.py probar data/fletes.enc.json` |
| Error de CORS en la consola | `ALLOWED_ORIGINS` no coincide con el origen de la página | Debe ser exactamente `https://logitrans-desarrollos.github.io` |
| Indicadores vacíos | Falta el enlace `DB` a D1 o no se ejecutó `schema.sql` | DESPLIEGUE.md 2.1 y 2.2 |
| Intentos fallidos de ingreso | Ahora los registra Auth0 | Auth0 → Monitoring → Logs |
