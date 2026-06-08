import crypto.PasswordUtil;
import model.Usuario;
import service.AdminService;
import service.AuthService;
import service.UserService;
import storage.UsuarioRepository;
import ui.MenuAdmin;
import ui.MenuUsuario;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;

/**
 * Punto de entrada del Sistema de Login Seguro.
 *
 * <p>Esta clase se encarga de:</p>
 * <ul>
 *   <li>Crear todas las dependencias del sistema (repositorio, servicios y menús).</li>
 *   <li>Detectar si es la primera ejecución y crear el administrador por defecto.</li>
 *   <li>Mostrar el formulario de login y redirigir al menú correspondiente
 *       según el tipo de usuario autenticado (administrador o usuario común).</li>
 * </ul>
 *
 * <p><b>Cómo compilar y ejecutar:</b></p>
 *
 * <p>En Windows (PowerShell), desde la raíz del proyecto:</p>
 * <pre>
 *   $sources = Get-ChildItem -Recurse -Filter *.java src | Select-Object -ExpandProperty FullName
 *   javac -encoding UTF-8 -d out $sources
 *   java -cp out Main
 * </pre>
 *
 * <p>En Linux o macOS (Bash):</p>
 * <pre>
 *   find src -name "*.java" | xargs javac -encoding UTF-8 -d out
 *   java -cp out Main
 * </pre>
 */
public class Main {

    /**
     * Nombre del archivo donde se guardan los usuarios.
     * Se crea en el directorio desde donde se ejecuta el programa.
     */
    private static final String ARCHIVO_USUARIOS = "usuarios.txt";

    /**
     * Credenciales del administrador que se crean en la primera ejecución.
     * Se recomienda cambiar la contraseña después del primer login.
     */
    private static final String ADMIN_USERNAME          = "admin";
    private static final String ADMIN_CONTRASENA_DEFAULT = "Admin123";

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        UsuarioRepository repo = new UsuarioRepository(ARCHIVO_USUARIOS);

        // Verificar si es la primera ejecución y crear el admin si es necesario.
        try {
            inicializarSistema(repo);
        } catch (IOException e) {
            System.err.println("[ERROR FATAL] No se pudo inicializar el sistema: " + e.getMessage());
            return;
        }

        // Crear los servicios y los menús, inyectando sus dependencias.
        AuthService  authService  = new AuthService(repo);
        AdminService adminService = new AdminService(repo);
        UserService  userService  = new UserService(repo);

        MenuAdmin   menuAdmin   = new MenuAdmin(adminService, authService, scanner);
        MenuUsuario menuUsuario = new MenuUsuario(userService, authService, scanner);

        System.out.println("╔══════════════════════════════════════╗");
        System.out.println("║      SISTEMA DE LOGIN SEGURO         ║");
        System.out.println("║   Algoritmo: PBKDF2-HMAC-SHA256      ║");
        System.out.println("╚══════════════════════════════════════╝");

        // Bucle principal: el programa sigue corriendo hasta que el usuario elige salir.
        while (true) {
            System.out.println("\n  [L] Iniciar sesión");
            System.out.println("  [S] Salir del programa");
            System.out.print("  Opción: ");

            String opcion = scanner.nextLine().trim().toUpperCase();

            if (opcion.equals("S")) {
                System.out.println("\n  Hasta luego.");
                break;
            }

            if (!opcion.equals("L")) {
                System.out.println("  Opción no válida.");
                continue;
            }

            // ── Formulario de login ──────────────────────────────────────────
            System.out.print("\n  Usuario: ");
            String username = scanner.nextLine().trim();

            System.out.print("  Contraseña: ");
            String contrasena = scanner.nextLine();

            AuthService.ResultadoLogin resultado;
            try {
                resultado = authService.login(username, contrasena);
            } catch (IOException e) {
                System.err.println("  [ERROR] No se pudo procesar el login: " + e.getMessage());
                continue;
            }

            switch (resultado) {
                case USUARIO_NO_EXISTE ->
                        System.out.println("\n  No existe ningún usuario con ese nombre.");

                case CONTRASENA_INCORRECTA ->
                        System.out.println("\n  Contraseña incorrecta.");

                case EXITOSO_DEBE_CAMBIAR_CONTRASENA -> {
                    // El admin blanqueó la contraseña: se obliga al usuario a establecer una nueva.
                    Usuario sesion = authService.getSesionActiva();
                    menuUsuario.forzarCambioContrasena(sesion);
                    menuUsuario.mostrar(sesion);
                }

                case EXITOSO -> {
                    // Redirigir al menú correspondiente según el rol del usuario.
                    Usuario sesion = authService.getSesionActiva();
                    if (sesion.isAdmin()) {
                        menuAdmin.mostrar(sesion);
                    } else {
                        menuUsuario.mostrar(sesion);
                    }
                }
            }
        }

        scanner.close();
    }

    /**
     * Inicializa el sistema en la primera ejecución.
     *
     * <p>Si el archivo {@code usuarios.txt} no existe o no contiene ningún
     * administrador, se crea el usuario administrador con las credenciales
     * por defecto definidas en esta clase.</p>
     *
     * <p>En ejecuciones posteriores este método no hace nada, porque el
     * administrador ya existe en el archivo.</p>
     *
     * @param repo repositorio de usuarios
     * @throws IOException si ocurre un error al crear el archivo o escribir el admin
     */
    private static void inicializarSistema(UsuarioRepository repo) throws IOException {
        // Si ya existe un administrador, el sistema ya fue inicializado antes.
        if (repo.existeAdmin()) {
            return;
        }

        System.out.println("[INICIO] Primera ejecución detectada.");
        System.out.println("[INICIO] Creando usuario administrador por defecto...");

        // Generar salt aleatorio y calcular el hash PBKDF2 de la contraseña por defecto.
        String salt = PasswordUtil.generarSaltHex();
        String hash = PasswordUtil.hashear(ADMIN_CONTRASENA_DEFAULT, salt);

        // El campo lastLogin queda vacío porque el admin aún no ha iniciado sesión.
        Usuario admin = new Usuario(ADMIN_USERNAME, hash, salt, "", true);

        List<Usuario> lista = new ArrayList<>();
        lista.add(admin);
        repo.guardarTodos(lista);

        System.out.println("[INICIO] Administrador creado exitosamente.");
        System.out.println("[INICIO]   Usuario:    " + ADMIN_USERNAME);
        System.out.println("[INICIO]   Contraseña: " + ADMIN_CONTRASENA_DEFAULT);
        System.out.println("[INICIO] Se recomienda cambiar la contraseña después del primer login.");
        System.out.println();
    }
}
