package server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import crypto.PasswordUtil;
import model.Usuario;
import storage.UsuarioRepository;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * Punto de entrada del servidor web del Sistema de Login Seguro.
 *
 * <p>Levanta un servidor HTTP en el puerto 8080 usando la API
 * {@code com.sun.net.httpserver} incluida en el JDK (sin dependencias externas).
 * Sirve el frontend desde {@code web/index.html} y expone la API REST en {@code /api/}.</p>
 *
 * <p><b>Cómo compilar y ejecutar:</b></p>
 *
 * <p>Windows (PowerShell):</p>
 * <pre>
 *   $sources = Get-ChildItem -Recurse -Filter *.java src | Select-Object -ExpandProperty FullName
 *   javac -encoding UTF-8 -d out $sources
 *   java -cp out server.LoginServer
 * </pre>
 *
 * <p>Linux / macOS (Bash):</p>
 * <pre>
 *   find src -name "*.java" | xargs javac -encoding UTF-8 -d out
 *   java -cp out server.LoginServer
 * </pre>
 *
 * <p>Luego abrir: <a href="http://localhost:8080">http://localhost:8080</a></p>
 */
public class LoginServer {

    private static final int    PUERTO          = 8080;
    private static final String ARCHIVO_USUARIOS = "usuarios.txt";
    private static final String ADMIN_USERNAME   = "admin";
    private static final String ADMIN_PASSWORD   = "Admin123";

    public static void main(String[] args) throws Exception {
        UsuarioRepository repo = new UsuarioRepository(ARCHIVO_USUARIOS);
        inicializarSistema(repo);

        SessionManager sessions = new SessionManager();
        ApiHandler     api      = new ApiHandler(repo, sessions);

        HttpServer server = HttpServer.create(new InetSocketAddress(PUERTO), 0);
        server.createContext("/api/", api);
        server.createContext("/", new FrontendHandler());
        server.start();

        System.out.println("╔══════════════════════════════════════════╗");
        System.out.println("║   Servidor web iniciado correctamente    ║");
        System.out.println("╠══════════════════════════════════════════╣");
        System.out.printf( "║   URL:  http://localhost:%d              ║%n", PUERTO);
        System.out.println("║   Para detener: Ctrl + C                 ║");
        System.out.println("╚══════════════════════════════════════════╝");
        System.out.println();
        System.out.println("  Usuario admin: " + ADMIN_USERNAME);
        System.out.println("  Contraseña:    " + ADMIN_PASSWORD);
    }

    /**
     * Crea el administrador por defecto si el sistema se está ejecutando por primera vez.
     */
    private static void inicializarSistema(UsuarioRepository repo) throws IOException {
        if (repo.existeAdmin()) return;

        System.out.println("[INICIO] Primera ejecución — creando administrador por defecto...");
        String salt = PasswordUtil.generarSaltHex();
        String hash = PasswordUtil.hashear(ADMIN_PASSWORD, salt);
        Usuario admin = new Usuario(ADMIN_USERNAME, hash, salt, "", true);
        List<Usuario> lista = new ArrayList<>();
        lista.add(admin);
        repo.guardarTodos(lista);
        System.out.println("[INICIO] Administrador creado: " + ADMIN_USERNAME + " / " + ADMIN_PASSWORD);
    }

    // ── Handler para servir el frontend ──────────────────────────────────────

    /**
     * Sirve el archivo {@code web/index.html} para cualquier ruta que no sea {@code /api/}.
     * Esto permite que el navegador acceda al frontend desde cualquier ruta.
     */
    static class FrontendHandler implements HttpHandler {

        @Override
        public void handle(HttpExchange ex) throws IOException {
            String path = ex.getRequestURI().getPath();

            // Mapear la ruta a un archivo dentro de la carpeta web/
            String filePath = "web" + (path.equals("/") ? "/index.html" : path);
            File file = new File(filePath);

            if (!file.exists() || file.isDirectory()) {
                // Para rutas no encontradas, servir index.html (SPA routing)
                file = new File("web/index.html");
            }

            String contentType = getContentType(file.getName());
            byte[] content = Files.readAllBytes(file.toPath());

            ex.getResponseHeaders().add("Content-Type", contentType);
            ex.sendResponseHeaders(200, content.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(content);
            }
        }

        /** Determina el Content-Type según la extensión del archivo. */
        private String getContentType(String fileName) {
            if (fileName.endsWith(".html")) return "text/html; charset=utf-8";
            if (fileName.endsWith(".css"))  return "text/css; charset=utf-8";
            if (fileName.endsWith(".js"))   return "application/javascript; charset=utf-8";
            if (fileName.endsWith(".png"))  return "image/png";
            if (fileName.endsWith(".jpg"))  return "image/jpeg";
            return "text/plain; charset=utf-8";
        }
    }
}
