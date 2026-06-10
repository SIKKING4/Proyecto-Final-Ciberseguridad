# Sistema de Login Seguro — PBKDF2WithHmacSHA256

**Integrantes:**
- Simon Reyes — A00400880
- Dario Marquinez — A00401286
- Sebastian Jimenez — A00401374

---

Sistema de autenticación en Java que aplica criptografía moderna para el almacenamiento
seguro de contraseñas mediante el algoritmo **PBKDF2WithHmacSHA256** con salt aleatorio,
usando exclusivamente la API criptográfica estándar del JDK. Cuenta con dos modos de uso:
una **interfaz web** con frontend en el navegador y una **interfaz de consola** clásica.

---

## Requisitos

- Java 11 o superior (JDK, no solo JRE)
- No requiere dependencias externas ni frameworks

Verificar versión instalada:
```
java -version
javac -version
```

---

## Compilación

### Windows (PowerShell)
```powershell
# Desde la raíz del proyecto
$sources = Get-ChildItem -Recurse -Filter *.java src | Select-Object -ExpandProperty FullName
javac -encoding UTF-8 -d out $sources
```

### Linux / macOS (Bash)
```bash
find src -name "*.java" | xargs javac -encoding UTF-8 -d out
```

---

## Modo 1 — Interfaz web (recomendado para demostración)

Inicia un servidor HTTP en el puerto 8080 que sirve un frontend completo en el navegador.

```
java -cp out server.LoginServer
```

Luego abrir en el navegador: **http://localhost:8080**

En la primera ejecución el sistema crea automáticamente los siguientes usuarios:

| Rol | Usuario | Contraseña |
|-----|---------|------------|
| Administrador | `admin` | `Admin123` |
| Usuario común | `juan` | `Clave123` |
| Usuario común | `maria` | `Clave456` |

Para detener el servidor: `Ctrl + C` en la terminal.

### Funcionalidades del panel web

**Administrador:**
- Ver lista de usuarios registrados
- Crear nuevos usuarios
- Eliminar un usuario
- Blanquear la contraseña de un usuario

**Usuario común:**
- Ver fecha y hora del último inicio de sesión
- Cambiar su propia contraseña
- Cambio forzado de contraseña si el admin la restableció

---

## Modo 2 — Interfaz de consola

Versión original interactiva por línea de comandos.

```
java -cp out Main
```

En la primera ejecución crea el administrador por defecto:

| Campo | Valor |
|-------|-------|
| Usuario | `admin` |
| Contraseña | `Admin123` |

---

## Estructura del proyecto

```
src/
  Main.java                        Punto de entrada de la versión consola
  model/
    Usuario.java                   Entidad de usuario (username, hash, salt, lastLogin, isAdmin)
  crypto/
    PasswordUtil.java              Lógica criptográfica: PBKDF2, salt, verificación
  storage/
    UsuarioRepository.java         Persistencia en archivo usuarios.txt
  service/
    AuthService.java               Autenticación y gestión de sesión
    AdminService.java              Operaciones del administrador
    UserService.java               Operaciones del usuario común
  ui/
    MenuAdmin.java                 Menú interactivo del administrador (consola)
    MenuUsuario.java               Menú interactivo del usuario común (consola)
  server/
    LoginServer.java               Servidor HTTP — punto de entrada del modo web
    ApiHandler.java                Maneja todas las rutas de la API REST (/api/*)
    SessionManager.java            Gestión de sesiones con tokens UUID en memoria
web/
  index.html                       Frontend completo (HTML + CSS + JS vanilla)
usuarios.txt                       Archivo de persistencia (generado en ejecución)
INFORME.md                         Informe del proyecto
```

---

## API REST (modo web)

| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/api/login` | Autenticarse — devuelve token de sesión |
| POST | `/api/logout` | Cerrar sesión |
| GET | `/api/admin/users` | Listar usuarios comunes |
| POST | `/api/admin/users` | Crear usuario |
| DELETE | `/api/admin/users?username=...` | Eliminar usuario |
| POST | `/api/admin/reset` | Blanquear contraseña |
| GET | `/api/user/lastlogin` | Ver último login |
| POST | `/api/user/password` | Cambiar contraseña |
| POST | `/api/user/forcepassword` | Cambio forzado de contraseña |

Las rutas protegidas requieren la cabecera `X-Session-Token` con el token obtenido al hacer login.

---

## Formato del archivo usuarios.txt

Cada línea representa un usuario con sus campos separados por `|`:

```
username|hashHex|saltHex|lastLogin|isAdmin
```

Se usa `|` y no `:` porque el campo `lastLogin` contiene `:` en la hora (ej. `14:30:00`),
lo que causaría conflicto si el separador fuera el mismo carácter.

Ejemplo real:
```
admin|4e4420ba753f...|e36098ebac08...|2026-06-08 14:26:24|true
juan|9f2a1bd8c3e1...|a7f209dc4b12...|2026-06-07 09:15:00|false
```

Las contraseñas **nunca** se almacenan en texto plano.

---

## Detalles criptográficos

| Parámetro | Valor | Justificación |
|-----------|-------|---------------|
| Algoritmo | PBKDF2WithHmacSHA256 | Recomendado por NIST SP 800-132 y OWASP |
| Iteraciones | 310.000 | Recomendación OWASP 2023 para PBKDF2-SHA256 |
| Longitud del hash | 256 bits (32 bytes) | Igual al tamaño de la función subyacente SHA-256 |
| Longitud del salt | 128 bits (16 bytes) | Suficiente para evitar colisiones y tablas rainbow |
| Generador del salt | `java.security.SecureRandom` | CSPRNG — seguro para uso criptográfico |
| Codificación | Hexadecimal | Legible y sin problemas de compatibilidad |
