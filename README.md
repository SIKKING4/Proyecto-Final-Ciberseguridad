# Sistema de Login Seguro — PBKDF2WithHmacSHA256

**Integrantes:**
- Simon Reyes — A00400880
- Dario Marquinez — A00401286
- Sebastian Jimenez — A00401374

---

Sistema de autenticación de consola en Java que aplica criptografía moderna para el
almacenamiento seguro de contraseñas mediante el algoritmo **PBKDF2WithHmacSHA256**
con salt aleatorio, usando exclusivamente la API criptográfica estándar del JDK.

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

## Ejecución

```
java -cp out Main
```

El archivo `usuarios.txt` se crea automáticamente en el directorio donde se ejecuta
el programa. En la primera ejecución se crea el administrador por defecto:

| Campo      | Valor      |
|------------|------------|
| Usuario    | `admin`    |
| Contraseña | `Admin123` |

---

## Estructura del proyecto

```
src/
  Main.java                    Punto de entrada, inicialización del sistema
  model/
    Usuario.java               Entidad de usuario (username, hash, salt, lastLogin, isAdmin)
  crypto/
    PasswordUtil.java          Lógica criptográfica: PBKDF2, salt, verificación
  storage/
    UsuarioRepository.java     Persistencia en archivo usuarios.txt
  service/
    AuthService.java           Autenticación y gestión de sesión
    AdminService.java          Operaciones del administrador
    UserService.java           Operaciones del usuario común
  ui/
    MenuAdmin.java             Menú interactivo del administrador
    MenuUsuario.java           Menú interactivo del usuario común
usuarios.txt                   Archivo de persistencia (generado en ejecución)
INFORME.md                     Informe del proyecto
```

---

## Funcionalidades

### Administrador
| Opción | Descripción |
|--------|-------------|
| Listar usuarios | Muestra todos los usuarios comunes registrados |
| Crear usuario | Crea un nuevo usuario con contraseña inicial |
| Eliminar usuario | Elimina un usuario del sistema permanentemente |
| Blanquear contraseña | Establece la contraseña vacía; el usuario deberá cambiarla en su próximo login |

### Usuario común
| Opción | Descripción |
|--------|-------------|
| Ver último login | Muestra la fecha y hora del último inicio de sesión exitoso |
| Cambiar contraseña | Cambia la contraseña previa verificación de la contraseña actual |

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
