package server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import crypto.PasswordUtil;
import model.Usuario;
import service.AdminService;
import service.AuthService;
import service.UserService;
import storage.UsuarioRepository;

import java.io.*;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Manejador de todas las rutas de la API REST del servidor.
 *
 * <p>Rutas disponibles:</p>
 * <pre>
 *   POST   /api/login                        Autenticarse
 *   POST   /api/logout                       Cerrar sesión
 *   GET    /api/admin/users                  Listar usuarios comunes
 *   POST   /api/admin/users                  Crear usuario
 *   DELETE /api/admin/users?username=...     Eliminar usuario
 *   POST   /api/admin/reset                  Blanquear contraseña
 *   GET    /api/user/lastlogin               Ver último login
 *   POST   /api/user/password               Cambiar contraseña
 *   POST   /api/user/forcepassword          Cambio forzado de contraseña
 * </pre>
 *
 * <p>Las respuestas son siempre JSON. Los endpoints protegidos requieren
 * la cabecera {@code X-Session-Token} con un token válido obtenido del login.</p>
 */
public class ApiHandler implements HttpHandler {

    private final UsuarioRepository repo;
    private final AdminService      adminService;
    private final UserService       userService;
    private final SessionManager    sessions;

    public ApiHandler(UsuarioRepository repo, SessionManager sessions) {
        this.repo         = repo;
        this.adminService = new AdminService(repo);
        this.userService  = new UserService(repo);
        this.sessions     = sessions;
    }

    @Override
    public void handle(HttpExchange ex) throws IOException {
        // Cabeceras CORS para que el navegador acepte las respuestas
        ex.getResponseHeaders().add("Access-Control-Allow-Origin",  "*");
        ex.getResponseHeaders().add("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
        ex.getResponseHeaders().add("Access-Control-Allow-Headers", "Content-Type, X-Session-Token");
        ex.getResponseHeaders().add("Content-Type", "application/json; charset=utf-8");

        // Preflight OPTIONS — el navegador lo envía antes de peticiones con cabeceras personalizadas
        if ("OPTIONS".equals(ex.getRequestMethod())) {
            sendResponse(ex, 200, "{}");
            return;
        }

        String path   = ex.getRequestURI().getPath();
        String method = ex.getRequestMethod();

        try {
            if (path.equals("/api/login") && method.equals("POST")) {
                handleLogin(ex);
            } else if (path.equals("/api/logout") && method.equals("POST")) {
                handleLogout(ex);
            } else if (path.equals("/api/admin/users") && method.equals("GET")) {
                handleListarUsuarios(ex);
            } else if (path.equals("/api/admin/users") && method.equals("POST")) {
                handleCrearUsuario(ex);
            } else if (path.equals("/api/admin/users") && method.equals("DELETE")) {
                handleEliminarUsuario(ex);
            } else if (path.equals("/api/admin/reset") && method.equals("POST")) {
                handleBlanquearContrasena(ex);
            } else if (path.equals("/api/user/lastlogin") && method.equals("GET")) {
                handleUltimoLogin(ex);
            } else if (path.equals("/api/user/password") && method.equals("POST")) {
                handleCambiarContrasena(ex);
            } else if (path.equals("/api/user/forcepassword") && method.equals("POST")) {
                handleCambioForzado(ex);
            } else {
                sendResponse(ex, 404, json("error", "Ruta no encontrada"));
            }
        } catch (Exception e) {
            sendResponse(ex, 500, json("error", "Error interno: " + e.getMessage()));
        }
    }

    // ── Endpoints ────────────────────────────────────────────────────────────

    /** POST /api/login — autentica al usuario y devuelve un token de sesión. */
    private void handleLogin(HttpExchange ex) throws IOException {
        Map<String, String> body = parseBody(ex);
        String username  = body.getOrDefault("username", "");
        String password  = body.getOrDefault("password", "");

        // Reutilizar la lógica de autenticación existente a través de AuthService.
        // Creamos una instancia temporal solo para ejecutar el login.
        AuthService auth = new AuthService(repo);
        AuthService.ResultadoLogin resultado;
        try {
            resultado = auth.login(username, password);
        } catch (Exception e) {
            sendResponse(ex, 500, json("error", "Error al procesar login"));
            return;
        }

        switch (resultado) {
            case USUARIO_NO_EXISTE -> sendResponse(ex, 401,
                    json("error", "Usuario no encontrado"));
            case CONTRASENA_INCORRECTA -> sendResponse(ex, 401,
                    json("error", "Contraseña incorrecta"));
            case EXITOSO, EXITOSO_DEBE_CAMBIAR_CONTRASENA -> {
                Usuario usuario = auth.getSesionActiva();
                String  token   = sessions.crearSesion(usuario);
                boolean mustChange = resultado == AuthService.ResultadoLogin.EXITOSO_DEBE_CAMBIAR_CONTRASENA;
                String  role    = usuario.isAdmin() ? "admin" : "user";
                sendResponse(ex, 200,
                    "{\"token\":\"" + token + "\",\"role\":\"" + role +
                    "\",\"username\":\"" + usuario.getUsername() +
                    "\",\"mustChange\":" + mustChange + "}");
            }
        }
    }

    /** POST /api/logout — invalida el token de sesión. */
    private void handleLogout(HttpExchange ex) throws IOException {
        String token = ex.getRequestHeaders().getFirst("X-Session-Token");
        sessions.cerrarSesion(token);
        sendResponse(ex, 200, json("ok", "true"));
    }

    /** GET /api/admin/users — lista los usuarios comunes (solo admin). */
    private void handleListarUsuarios(HttpExchange ex) throws IOException {
        if (!esAdmin(ex)) return;
        List<String> usuarios = adminService.listarUsuariosComunes();
        // Construir array JSON manualmente
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < usuarios.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(usuarios.get(i)).append("\"");
        }
        sb.append("]");
        sendResponse(ex, 200, sb.toString());
    }

    /** POST /api/admin/users — crea un usuario nuevo (solo admin). */
    private void handleCrearUsuario(HttpExchange ex) throws IOException {
        if (!esAdmin(ex)) return;
        Map<String, String> body = parseBody(ex);
        String username = body.getOrDefault("username", "").trim();
        String password = body.getOrDefault("password", "");

        if (username.isEmpty() || password.isEmpty()) {
            sendResponse(ex, 400, json("error", "Nombre de usuario y contraseña son requeridos"));
            return;
        }
        if (username.contains("|")) {
            sendResponse(ex, 400, json("error", "El nombre no puede contener el carácter '|'"));
            return;
        }
        boolean creado = adminService.crearUsuario(username, password);
        if (creado) {
            sendResponse(ex, 200, json("ok", "Usuario creado correctamente"));
        } else {
            sendResponse(ex, 409, json("error", "Ya existe un usuario con ese nombre"));
        }
    }

    /** DELETE /api/admin/users?username=... — elimina un usuario (solo admin). */
    private void handleEliminarUsuario(HttpExchange ex) throws IOException {
        if (!esAdmin(ex)) return;
        String query    = ex.getRequestURI().getQuery();
        String username = getQueryParam(query, "username");

        if (username == null || username.isEmpty()) {
            sendResponse(ex, 400, json("error", "Parámetro 'username' requerido"));
            return;
        }
        try {
            boolean eliminado = adminService.eliminarUsuario(username);
            if (eliminado) {
                sendResponse(ex, 200, json("ok", "Usuario eliminado correctamente"));
            } else {
                sendResponse(ex, 404, json("error", "Usuario no encontrado"));
            }
        } catch (IllegalArgumentException e) {
            sendResponse(ex, 403, json("error", e.getMessage()));
        }
    }

    /** POST /api/admin/reset — blanquea la contraseña de un usuario (solo admin). */
    private void handleBlanquearContrasena(HttpExchange ex) throws IOException {
        if (!esAdmin(ex)) return;
        Map<String, String> body = parseBody(ex);
        String username = body.getOrDefault("username", "").trim();

        if (username.isEmpty()) {
            sendResponse(ex, 400, json("error", "Nombre de usuario requerido"));
            return;
        }
        try {
            boolean ok = adminService.blanquearContrasena(username);
            if (ok) {
                sendResponse(ex, 200, json("ok", "Contraseña restablecida a vacío"));
            } else {
                sendResponse(ex, 404, json("error", "Usuario no encontrado"));
            }
        } catch (IllegalArgumentException e) {
            sendResponse(ex, 403, json("error", e.getMessage()));
        }
    }

    /** GET /api/user/lastlogin — devuelve la fecha del último login (usuario autenticado). */
    private void handleUltimoLogin(HttpExchange ex) throws IOException {
        Usuario usuario = requireAuth(ex);
        if (usuario == null) return;

        String lastLogin = userService.consultarUltimoLogin(usuario.getUsername());
        sendResponse(ex, 200, "{\"lastLogin\":\"" + lastLogin + "\"}");
    }

    /** POST /api/user/password — cambia la contraseña del usuario autenticado. */
    private void handleCambiarContrasena(HttpExchange ex) throws IOException {
        Usuario usuario = requireAuth(ex);
        if (usuario == null) return;

        Map<String, String> body = parseBody(ex);
        String actual = body.getOrDefault("current",  "");
        String nueva  = body.getOrDefault("newpass",  "");

        if (nueva.isEmpty()) {
            sendResponse(ex, 400, json("error", "La nueva contraseña no puede estar vacía"));
            return;
        }

        UserService.ResultadoCambio resultado =
                userService.cambiarContrasena(usuario.getUsername(), actual, nueva);

        switch (resultado) {
            case EXITOSO ->
                    sendResponse(ex, 200, json("ok", "Contraseña cambiada correctamente"));
            case CONTRASENA_ACTUAL_INCORRECTA ->
                    sendResponse(ex, 401, json("error", "La contraseña actual es incorrecta"));
            case CONTRASENA_NUEVA_INVALIDA ->
                    sendResponse(ex, 400, json("error", "La nueva contraseña no puede estar vacía"));
            default ->
                    sendResponse(ex, 500, json("error", "Error inesperado"));
        }
    }

    /** POST /api/user/forcepassword — establece nueva contraseña sin verificar la actual (cambio forzado). */
    private void handleCambioForzado(HttpExchange ex) throws IOException {
        Usuario usuario = requireAuth(ex);
        if (usuario == null) return;

        Map<String, String> body = parseBody(ex);
        String nueva = body.getOrDefault("newpass", "");

        if (nueva.isEmpty()) {
            sendResponse(ex, 400, json("error", "La nueva contraseña no puede estar vacía"));
            return;
        }

        userService.forzarCambioContrasena(usuario.getUsername(), nueva);
        sendResponse(ex, 200, json("ok", "Contraseña actualizada correctamente"));
    }

    // ── Helpers de autenticación ─────────────────────────────────────────────

    /**
     * Verifica que la petición tenga un token de sesión válido.
     * Si no lo tiene, envía 401 y devuelve null.
     */
    private Usuario requireAuth(HttpExchange ex) throws IOException {
        String  token   = ex.getRequestHeaders().getFirst("X-Session-Token");
        Usuario usuario = sessions.obtenerUsuario(token);
        if (usuario == null) {
            sendResponse(ex, 401, json("error", "Sesión no válida o expirada"));
        }
        return usuario;
    }

    /**
     * Verifica que la petición venga de un administrador.
     * Si no lo es, envía 401 o 403 y devuelve false.
     */
    private boolean esAdmin(HttpExchange ex) throws IOException {
        Usuario usuario = requireAuth(ex);
        if (usuario == null) return false;
        if (!usuario.isAdmin()) {
            sendResponse(ex, 403, json("error", "Acceso denegado: se requiere rol de administrador"));
            return false;
        }
        return true;
    }

    // ── Helpers de HTTP ──────────────────────────────────────────────────────

    /** Envía una respuesta HTTP con el código y cuerpo indicados. */
    private void sendResponse(HttpExchange ex, int code, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    /**
     * Lee y parsea el cuerpo de la petición como application/x-www-form-urlencoded.
     * Ejemplo: "username=admin&password=123" → {"username":"admin","password":"123"}
     */
    private Map<String, String> parseBody(HttpExchange ex) throws IOException {
        Map<String, String> params = new HashMap<>();
        try (InputStream is = ex.getRequestBody()) {
            String body = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            for (String par : body.split("&")) {
                String[] kv = par.split("=", 2);
                if (kv.length == 2) {
                    String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
                    String val = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                    params.put(key, val);
                }
            }
        }
        return params;
    }

    /** Extrae el valor de un parámetro de la query string. */
    private String getQueryParam(String query, String key) {
        if (query == null) return null;
        for (String par : query.split("&")) {
            String[] kv = par.split("=", 2);
            if (kv.length == 2 && kv[0].equals(key)) {
                return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    /** Construye un objeto JSON simple de un solo campo. */
    private String json(String key, String value) {
        return "{\"" + key + "\":\"" + value + "\"}";
    }
}
