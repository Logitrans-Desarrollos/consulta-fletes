# Consulta de Fletes Logitrans

Página web estática (GitHub Pages) para consultar tarifas de flete, con ingreso por **cédula + PIN**, módulo de **indicadores de uso** y **gestión de usuarios** desde la misma página.

Todo lo que se publica está cifrado: las tarifas, la lista de personas y el registro de uso solo se abren en el navegador con un PIN válido.

---

## 1. Estructura del repositorio

```
/                               ← raíz del repo = raíz del sitio
├── index.html                  La página completa (diseño + lógica)
├── config.json                 Repositorio y registro central de uso
├── data/
│   ├── fletes.enc.json         Tarifas cifradas. Lo actualiza Databricks
│   ├── usuarios.json           Accesos (claves por persona; sin PIN ni nombres legibles)
│   └── directorio.enc.json     Lista de personas. Solo la abre el administrador (se crea en la configuración inicial)
├── sw.js                       Limpia el service worker de la versión anterior
├── robots.txt                  Evita que los buscadores indexen la página
├── .nojekyll
└── README.md
```

No hay Excel, contraseñas ni scripts en el repositorio.

---

## 2. Perfiles

| Perfil | Asistente | Tarifas | Indicadores | Usuarios |
|---|:-:|:-:|:-:|:-:|
| **Administrador** | ✔ | ✔ | ✔ | ✔ (agregar, editar, desactivar, eliminar) |
| **Profesional** | ✔ | ✔ | ✔ | — |
| **Consulta** | ✔ | — | — | — |

Los permisos no son solo visuales. Las llaves para abrir los indicadores solo van dentro del acceso de Profesionales y Administrador, y la llave del directorio de personas solo dentro del acceso del Administrador.

---

## 3. Puesta en marcha (una sola vez)

### 3.1 Limpiar el repositorio

En `Logitrans-Desarrollos/consulta-fletes` borre lo que ya no se usa: la carpeta `consulta-fletes/`, `localidad_1000164.html` y, si existen, `datos.json`, `manifest.webmanifest`, `icon-192.png`, `icon-512.png` y `HANDOFF_*.md`.

> **Importante:** si `datos.json` tenía tarifas sin cifrar, eran públicas mientras estuvo publicado. Borrarlo del repo no lo saca del historial de Git. Si eso le preocupa, la forma limpia es crear el repositorio de nuevo con estos archivos.

### 3.2 Subir estos archivos

**Add file → Upload files** → arrastre todo el contenido de esta carpeta (incluidos `data/`, `.nojekyll` y `config.json`) → **Commit changes** en `main`.

### 3.3 GitHub Pages

**Settings → Pages → Build and deployment → Source: Deploy from a branch → Branch: `main` / `(root)` → Save.**

La página queda en `https://logitrans-desarrollos.github.io/consulta-fletes/`.

### 3.4 Secret de Databricks

La clave de datos (archivo `CLAVE_DATOS.txt`, entregado aparte) debe quedar en Databricks:

```bash
databricks secrets create-scope fletes
databricks secrets put-secret fletes clave_datos
# pegue la clave cuando la pida
```

### 3.5 Configuración inicial en la página

1. Abra la página. Como todavía no hay usuarios, aparece **Configuración inicial**.
2. Escriba su cédula, nombre, un PIN, la **clave de datos** y un **token de GitHub** (ver 3.6).
3. **Crear administrador.** La página crea su acceso, las llaves de indicadores y el directorio, y los publica en el repo.

Después de esto, el formulario de configuración inicial no vuelve a aparecer.

### 3.6 Token de GitHub del administrador

GitHub → **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**:

- **Resource owner:** `Logitrans-Desarrollos`
- **Repository access:** *Only select repositories* → `consulta-fletes`
- **Permissions → Contents:** *Read and write*

La página lo pide para publicar cambios de usuarios y lo guarda **cifrado** en su navegador. Puede usar el mismo token de Databricks si tiene acceso a este repo.

---

## 4. Actualización de tarifas (Databricks)

El notebook `databricks_publicar_fletes.py` (entregado aparte; **no** va en este repo) hace lo siguiente:

1. Lee el Excel desde su Volume: `RUTA_EXCEL = "/Volumes/<catalogo>/<esquema>/<volumen>/Fletes_Torre_Control.xlsx"`.
2. Lo convierte y lo cifra con el secret `fletes/clave_datos`.
3. Lo sube a **`data/fletes.enc.json`**. No cambie esta ruta.
4. Si las tarifas no cambiaron, no hace commit.

Agréguelo como **última tarea** del Job de fletes. La página muestra los datos nuevos 1–2 minutos después del commit.

La ciudad de origen sale del código DANE de `CIUDADDESDE` (por ejemplo, Planta Rioclaro → Jerusalén). Si escribe "jerusalen" o "planta rioclaro" en el asistente, encuentra la misma ubicación.

---

## 5. Gestión de usuarios (solo Administrador)

Pestaña **Usuarios**:

- **Agregar:** cédula, nombre, perfil y PIN (botón **Generar** para uno aleatorio). La página muestra el PIN **una sola vez** para que se lo comparta a la persona.
- **Editar / PIN:** cambia nombre o perfil. Siempre asigna un PIN nuevo, porque el anterior no se puede recuperar.
- **Desactivar:** la persona deja de poder ingresar y se conserva en la lista. Para activarla de nuevo se le asigna un PIN nuevo.
- **Eliminar:** la saca de la lista y del acceso.
- **Cambiar mi PIN:** en su propia fila.
- **Exportar:** CSV de personas, sin PIN.

Los cambios quedan **pendientes** hasta que pulse **Guardar y publicar**, que hace un commit en el repo. Las personas pueden ingresar 1–2 minutos después.

---

## 6. Indicadores de uso

Pestaña **Indicadores** (Profesional y Administrador), con filtro de 7, 30 o 90 días, o todo:

- **Totales:** ingresos, personas activas, consultas, búsquedas sin coincidencia e intentos fallidos.
- **Actividad diaria:** ingresos y consultas por día.
- **Rutas más consultadas**, con cuántas personas distintas las buscan.
- **Personas que más ingresan:** perfil, número de consultas y último ingreso.
- **Materiales, orígenes y destinos** más consultados.
- **Búsquedas sin coincidencia:** lo que la gente escribe y no encuentra. Indica rutas o materiales que piden y no tienen tarifa.
- **Uso por hora del día y por día de la semana.**
- **Intentos de ingreso fallidos** por cédula, como alerta de seguridad.
- **Dispositivos y perfiles:** móvil o escritorio.
- **Personas sin ingresos en el periodo** (solo el administrador).
- **Actividad reciente** y **Descargar CSV** para analizar en Excel o Power BI.

### 6.1 Registro central (necesario para ver a todas las personas)

Una página de GitHub Pages no puede guardar datos por sí sola. Sin registro central, los indicadores muestran solo la actividad del navegador que los abre (la página lo avisa con un mensaje). Para ver a todas las personas, el registro se guarda en una tabla de **Azure Storage**. Cada evento va **cifrado**; solo Profesionales y el Administrador pueden leerlo. El costo es de centavos al mes.

1. **Portal de Azure → Cuenta de almacenamiento** (una existente o nueva) → **Tablas → + Tabla** → nombre `eventosfletes`.
2. **Uso compartido de recursos (CORS) → Table service**:
   - Orígenes permitidos: `https://logitrans-desarrollos.github.io`
   - Métodos: `GET, POST, OPTIONS`
   - Encabezados permitidos: `*`
   - Encabezados expuestos: `*`
   - Antigüedad máxima: `3600`
3. **Firma de acceso compartido (SAS)**:
   - Servicios: *Tabla*
   - Tipos de recurso: *Objeto*
   - Permisos: **solo** *Lectura* y *Agregar*
   - Vencimiento: por ejemplo, 2 años
   - Solo HTTPS → **Generar SAS**
   - Copie el **token SAS** (empieza por `?sv=`).
4. En `config.json`:

```json
"registro": {
  "url": "https://<su-cuenta>.table.core.windows.net/eventosfletes?sv=...&sig=..."
}
```

Haga commit. Desde ese momento cada ingreso y consulta queda registrado. La SAS es visible en la página, pero solo permite **agregar y leer eventos cifrados**: no permite borrar ni leer su contenido sin la llave. Cuando venza la SAS, genere una nueva y actualice `config.json`.

---

## 7. Seguridad y límites

- **Datos cifrados.** Tarifas: AES-256-GCM. Acceso por persona: PBKDF2-SHA256 con 600.000 iteraciones sobre cédula + PIN. Eventos: RSA-OAEP + AES-GCM.
- **Retiro de personas.** Al desactivar o eliminar a alguien, pierde el acceso y su sesión recordada se cierra en el siguiente ingreso. Si esa persona guardó técnicamente la clave de datos mientras tenía acceso, podría seguir abriendo tarifas futuras. Para un retiro estricto, cambie la clave de datos en Databricks y vuelva a configurar los accesos.
- **Dispositivo recordado.** Si una persona marca "Recordar este dispositivo", su acceso queda guardado 12 horas en ese navegador. Recomiéndelo solo en equipos personales.
- **Token de GitHub.** Si se filtra, revóquelo en GitHub y cree otro. La página se lo pedirá de nuevo.

---

## 8. Solución de problemas

| Síntoma | Causa probable | Qué hacer |
|---|---|---|
| "Cédula o PIN incorrecto" para alguien recién creado | No se publicó o aún no se actualiza Pages | Pulsar **Guardar y publicar** y esperar 1–2 min |
| "La clave de datos no abre data/fletes.enc.json" | La clave escrita no es la del secret de Databricks | Usar la misma de `CLAVE_DATOS.txt` |
| "Ingresó, pero no se pudieron abrir las tarifas" | Databricks cifró con otra clave | Revisar el secret `fletes/clave_datos` |
| "El token no tiene permiso de escritura" | Token sin *Contents: Read and write* o sin acceso al repo | Crear el token como en 3.6 |
| Indicadores con el aviso "solo este navegador" | `registro.url` vacío | Configurar 6.1 |
| "No se pudo leer el registro central (403)" | SAS vencida o sin permiso de lectura | Generar SAS nueva (6.1, paso 3) |
| Error de CORS en la consola del navegador | Falta la regla CORS de Table service | 6.1, paso 2 |
| La página muestra la versión vieja | Caché del navegador | Recargar con Ctrl+F5 |
