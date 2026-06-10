# Informe: Sistema de Login con Criptografía PBKDF2

**Asignatura:** Ciberseguridad  
**Proyecto:** Opción 6 — Funcionalidad de login para una plataforma  
**Tecnología:** Java (API Criptográfica estándar — `javax.crypto`)  
**Algoritmo principal:** PBKDF2WithHmacSHA256 con salt aleatorio  

**Integrantes:**
- Simon Reyes — A00400880
- Dario Marquinez — A00401286
- Sebastian Jimenez — A00401374

---

## 1. Introducción

Este proyecto implementa un sistema de autenticación segura para una plataforma genérica,
con dos tipos de usuario: administrador y usuarios comunes. El objetivo central es aplicar
criptografía real para el almacenamiento de contraseñas, demostrando por qué las técnicas
modernas (PBKDF2 + salt) son superiores a enfoques ingenuos como MD5 o SHA-1 sin salt.

El sistema se desarrolló en **Java puro**, sin frameworks externos, y cuenta con dos modos
de uso: una **interfaz web** con servidor HTTP integrado y panel interactivo en el navegador,
y una **interfaz de consola** clásica. El modo web permite demostrar el sistema en tiempo real
sin necesidad de instalar nada adicional, ya que el propio servidor HTTP del JDK
(`com.sun.net.httpserver`) sirve tanto el frontend como la API REST.

---

## 2. Cómo se hizo el programa

### 2.1 Diseño de la arquitectura

Se optó por una arquitectura en capas. Las capas de lógica de negocio (`Services`, `Storage`,
`Crypto`) son compartidas entre la interfaz de consola y el servidor web. Esto evita duplicar
código y garantiza que ambas interfaces apliquen exactamente las mismas reglas de seguridad.

```
Interfaz web                   Interfaz consola
(navegador + HTTP)             (Scanner / stdin)
       │                              │
  ApiHandler                  MenuAdmin / MenuUsuario
       │                              │
       └──────────┬───────────────────┘
                  │
       Services (AuthService, AdminService, UserService)
                  │
       Repository (UsuarioRepository)  ──→  usuarios.txt
                  │
       Crypto (PasswordUtil)
```

Cada capa tiene una responsabilidad única. `PasswordUtil` solo sabe de criptografía,
`UsuarioRepository` solo sabe de I/O, los servicios solo saben de reglas de negocio, y
las interfaces (web o consola) solo saben de interacción con el usuario.

### 2.2 Criptografía: PBKDF2WithHmacSHA256

El núcleo del proyecto es la clase `PasswordUtil`. El proceso para almacenar una contraseña es:

**Paso 1 — Generar salt aleatorio:**
```java
SecureRandom random = new SecureRandom();
byte[] salt = new byte[16]; // 128 bits
random.nextBytes(salt);
```
`SecureRandom` obtiene entropía del sistema operativo (no es pseudoaleatoriedad simple).
Cada usuario tiene un salt distinto, generado en el momento de registrarse o cambiar contraseña.

**Paso 2 — Derivar clave con PBKDF2:**
```java
PBEKeySpec spec = new PBEKeySpec(contrasena.toCharArray(), salt, 310_000, 256);
SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
byte[] hash = factory.generateSecret(spec).getEncoded();
```
PBKDF2 aplica internamente HMAC-SHA256 **310.000 veces** sobre la contraseña y el salt.
Cada iteración toma el resultado de la anterior como entrada. El resultado es un hash de
32 bytes (256 bits) que es computacionalmente costoso de obtener.

**Paso 3 — Verificar:**
```java
// Se recalcula el hash con el mismo salt y se compara.
String hashIntento = hashear(contrasena, saltHex);
return hashIntento.equals(hashHex);
```
El salt nunca es secreto: se guarda junto al hash porque es necesario para la verificación.
Su función es garantizar unicidad, no confidencialidad.

### 2.3 Persistencia

Se usa un archivo de texto plano `usuarios.txt` con el formato:
```
username|hashHex|saltHex|lastLogin|isAdmin
```
Ejemplo real de una línea del archivo:
```
admin|4e4420ba753f29ce6ac522e74a6f9db51671445083a946a303df845ddcd81661|e36098ebac08e12af890741104920a13|2026-06-08 14:26:24|true
```
Se usa `|` como separador porque el campo `lastLogin` contiene el carácter `:` en la hora,
lo que causaría conflicto si se usara `:` como separador.
La contraseña `Admin123` nunca aparece en el archivo. Solo aparece su derivada PBKDF2.

### 2.4 Reglas de negocio implementadas

| Regla | Implementación |
|-------|---------------|
| Solo un admin | Se verifica en `UsuarioRepository.existeAdmin()` al inicializar |
| El admin no puede eliminarse | Validación en `AdminService.eliminarUsuario()` |
| Contraseña en blanco | Se hashea `""` con nuevo salt; se detecta en `AuthService.login()` |
| Forzar cambio tras blanqueo | `AuthService` retorna `EXITOSO_DEBE_CAMBIAR_CONTRASENA`; la UI redirige al cambio forzado |
| lastLogin | Se actualiza en cada login exitoso, antes de abrir la sesión |
| Nuevo salt en cada cambio | `UserService.cambiarContrasena()` genera salt nuevo siempre |

### 2.5 Servidor web y API REST

Para facilitar la demostración del sistema, se implementó un servidor HTTP usando
`com.sun.net.httpserver`, la librería incluida en el JDK desde Java 6. No requiere
ninguna dependencia externa.

**`LoginServer`** arranca el servidor en el puerto 8080 y registra dos contextos:
- `/api/` → manejado por `ApiHandler` (lógica de la API REST)
- `/` → manejado por `FrontendHandler` (sirve `web/index.html`)

**`ApiHandler`** expone los siguientes endpoints:

| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/api/login` | Autenticarse; devuelve token de sesión, rol y `mustChange` |
| POST | `/api/logout` | Invalidar el token |
| GET | `/api/admin/users` | Listar usuarios comunes (solo admin) |
| POST | `/api/admin/users` | Crear usuario (solo admin) |
| DELETE | `/api/admin/users?username=...` | Eliminar usuario (solo admin) |
| POST | `/api/admin/reset` | Blanquear contraseña (solo admin) |
| GET | `/api/user/lastlogin` | Ver último login (usuario autenticado) |
| POST | `/api/user/password` | Cambiar contraseña propia |
| POST | `/api/user/forcepassword` | Cambio forzado sin verificar la actual |

Las rutas protegidas requieren la cabecera `X-Session-Token` con un token UUID válido
devuelto por `/api/login`.

**`SessionManager`** guarda las sesiones activas en un `ConcurrentHashMap<String, Usuario>`.
Al reiniciar el servidor todas las sesiones expiran, lo cual es el comportamiento correcto
para el alcance de este proyecto.

**Frontend (`web/index.html`):** aplicación de página única (SPA) en HTML, CSS y JavaScript
vanilla, con tema oscuro. Contiene tres pantallas: login, cambio forzado de contraseña y
panel principal. El panel muestra opciones distintas según el rol:
- **Admin:** listar usuarios, crear usuario, eliminar usuario, blanquear contraseña.
- **Usuario común:** ver último login, cambiar contraseña.

En la pantalla de login hay un panel lateral con las credenciales de prueba: al hacer clic
en una tarjeta de credencial, el formulario se autocompleta automáticamente.

---

## 3. Dificultades encontradas

### 3.1 Encoding en Windows (UTF-8 vs Windows-1252)

**Problema:** Al intentar compilar en Windows con `javac`, el compilador usaba por defecto
el encoding `windows-1252`, lo que hacía que los caracteres especiales de los menús (╔, ║, ╚)
generaran cientos de errores de compilación.

**Solución:** Agregar el flag `-encoding UTF-8` al comando `javac`:
```
javac -encoding UTF-8 -d out $(find src -name "*.java")
```
Esto fue una enseñanza importante: el encoding del archivo fuente debe declararse
explícitamente cuando no coincide con el encoding por defecto del sistema.

### 3.2 Entender qué es el salt y cómo usarlo correctamente

**Problema:** Inicialmente no era intuitivo por qué el salt debe guardarse junto al hash
si supuestamente protege la contraseña. Parecía contradictorio.

**Solución:** Comprender que el salt **no es secreto**. Su propósito no es ocultar nada,
sino garantizar que dos usuarios con la misma contraseña tengan hashes completamente distintos,
haciendo inútiles las tablas rainbow precalculadas. El secreto real sigue siendo la contraseña
del usuario, que nunca se almacena.

### 3.3 Elegir las iteraciones correctas para PBKDF2

**Problema:** Los ejemplos en línea mostraban valores muy distintos: 1.000, 10.000, 65.536,
100.000. No era claro cuál era el correcto.

**Solución:** Consultar la guía oficial de OWASP (*Password Storage Cheat Sheet*, 2023), que
recomienda **310.000 iteraciones** para PBKDF2-HMAC-SHA256 en hardware moderno de 2023.
Este número hace que calcular un solo hash tome ~100ms, aceptable para un login pero
ruinoso para un ataque de diccionario (un atacante con GPU tardaría años en probar todas
las contraseñas comunes).

### 3.4 Detectar la contraseña en blanco

**Problema:** "Contraseña en blanco" no significa `null` ni un campo vacío en el archivo.
Es el hash legítimo de la cadena `""`. Era necesario detectarla después del login exitoso
para forzar el cambio.

**Solución:** En `AuthService.login()`, después de verificar que las credenciales son correctas,
se hace una segunda verificación específica:
```java
boolean contrasenaEnBlanco = PasswordUtil.verificar("", usuario.getHashHex(), usuario.getSaltHex());
```
Si es `true`, se retorna `EXITOSO_DEBE_CAMBIAR_CONTRASENA` en lugar de `EXITOSO`.

### 3.5 Implementar el servidor HTTP y CORS desde cero

**Problema:** Al construir el servidor web con `com.sun.net.httpserver`, las peticiones
desde el navegador al mismo `localhost:8080` fallaban en ciertos casos por CORS
(*Cross-Origin Resource Sharing*). Además, el navegador envía una petición preflight
`OPTIONS` antes de cualquier petición con cabeceras personalizadas (como `X-Session-Token`),
y si el servidor no la responde correctamente, bloquea la petición real.

**Solución:** Agregar las cabeceras CORS en cada respuesta del `ApiHandler`, y responder
explícitamente a las peticiones `OPTIONS` con código 200 sin cuerpo:
```java
ex.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
ex.getResponseHeaders().add("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
ex.getResponseHeaders().add("Access-Control-Allow-Headers", "Content-Type, X-Session-Token");
if ("OPTIONS".equals(ex.getRequestMethod())) {
    sendResponse(ex, 200, "{}");
    return;
}
```
Esto fue una lección práctica sobre cómo funciona la seguridad del navegador y el protocolo
CORS, que normalmente está oculta detrás de frameworks como Spring o Express.

---

## 4. Conclusiones

### 4.1 Por qué PBKDF2 y no MD5/SHA-1/SHA-256 simples

Las funciones de hash de propósito general (MD5, SHA-1, SHA-256) están diseñadas para ser
**rápidas**. Esto es desastroso para contraseñas: una GPU moderna puede calcular miles de
millones de hashes SHA-256 por segundo, haciendo que un ataque de diccionario sea trivial.

PBKDF2 está diseñado exactamente para lo contrario: ser **lento** de forma deliberada.
Las 310.000 iteraciones no aportan seguridad matemática adicional, pero sí hacen que cada
intento cueste tiempo de cómputo real, multiplicando el tiempo de un ataque de fuerza bruta
por factores de millones.

### 4.2 El rol del salt

Sin salt, si dos usuarios tienen la misma contraseña, tienen el mismo hash. Esto permite
dos ataques:
- **Tablas rainbow:** hashes precalculados de millones de contraseñas comunes.
- **Ataque de correlación:** si se filtra la base de datos, se descubren todos los usuarios
  que comparten contraseña con solo calcular el hash una vez.

Con salt único y aleatorio por usuario, ninguno de estos ataques es viable.

### 4.3 La API criptográfica de Java es suficiente y segura

No fue necesario usar bibliotecas externas como Bouncy Castle. El JDK incluye desde Java 8
una implementación de `PBKDF2WithHmacSHA256` en `javax.crypto.SecretKeyFactory` que es
correcta, auditada y mantenida por Oracle. Para uso educativo y producción de tamaño pequeño,
es completamente adecuada.

### 4.4 Principio de mínima exposición

En todo el sistema, la contraseña en texto plano existe solo durante milisegundos en memoria,
en el método `PasswordUtil.hashear()`. Después de derivar el hash, se llama `spec.clearPassword()`
para sobreescribir el array de caracteres en memoria. Nunca se serializa, nunca se loguea,
nunca se almacena. Este principio — exponer el secreto el mínimo tiempo posible en el mínimo
número de lugares — es fundamental en el diseño de sistemas seguros.

### 4.5 La separación de capas facilita agregar nuevas interfaces

El hecho de haber separado la lógica de negocio en servicios independientes de la interfaz
permitió agregar un servidor web completo sin modificar ninguna línea de criptografía,
persistencia o validaciones. `ApiHandler` simplemente llama a los mismos `AuthService`,
`AdminService` y `UserService` que usa la consola. Este es un ejemplo práctico de por qué
la arquitectura en capas es una buena práctica de ingeniería de software.

---

## Referencias

- OWASP. *Password Storage Cheat Sheet* (2023). https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html  
- NIST SP 800-132. *Recommendation for Password-Based Key Derivation*. NIST, 2010.  
- Oracle Java SE Documentation. *Class SecretKeyFactory* — `javax.crypto.SecretKeyFactory`.  
- Kaliski, B. *PKCS #5: Password-Based Cryptography Specification Version 2.0*. RFC 2898, 2000.  
- Oracle Java SE Documentation. *Package com.sun.net.httpserver* — servidor HTTP embebido del JDK.
