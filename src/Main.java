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
 * <p>Responsabilidades de esta clase:
 * <ul>
 *   <li>Crear e inyectar todas las dependencias (repositorio, servicios, menús).</li>
 *   <li>Inicializar el sistema en el primer arranque (crear el admin por defecto).</li>
 *   <li>Presentar el formulario de login y dirigir al menú correspondiente
 *       según el tipo de usuario autenticado.</li>
 * </ul>
 *
 * <p><b>Compilación y ejecución:</b>
 * <pre>
 *   Windows (PowerShell):
 *     javac -d out (Get-ChildItem -Recurse -Filter *.java src | Select-Object -ExpandProperty FullName)
 *     java -cp out Main
 *
 *   Linux / macOS (Bash):
 *     javac -d out $(find src -name "*.java")
 *     java -cp out Main
 * </pre>
 */
public class Main {

    // Nombre del archivo donde se persisten los usuarios.
    // Se crea en el directorio de trabajo actual al ejecutar el programa.
    private static final String ARCHIVO_USUARIOS = "usuarios.txt";

    // Credenciales del administrador por defecto (primera ejecucion).
    private static final String ADMIN_USERNAME = "admin";
    private static final String ADMIN_CONTRASENA_DEFAULT = "Admin123";

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        UsuarioRepository repo = new UsuarioRepository(ARCHIVO_USUARIOS);

        try {
            inicializarSistema(repo);
        } catch (IOException e) {
            System.err.println("[ERROR FATAL] No se pudo inicializar el sistema: " + e.getMessage());
            return;
        }

        AuthService authService   = new AuthService(repo);
        AdminService adminService = new AdminService(repo);
        UserService userService   = new UserService(repo);

        MenuAdmin   menuAdmin   = new MenuAdmin(adminService, authService, scanner);
        MenuUsuario menuUsuario = new MenuUsuario(userService, authService, scanner);

        System.out.println("╔══════════════════════════════════════╗");
        System.out.println("║    SISTEMA DE LOGIN SEGURO           ║");
        System.out.println("║    Criptografia: PBKDF2-HMAC-SHA256  ║");
        System.out.println("╚══════════════════════════════════════╝");

        // Bucle principal: el programa sigue corriendo hasta que el usuario
        // elige la opcion "Salir del programa" desde la pantalla de login.
        while (true) {
            System.out.println("\n  [L] Iniciar sesion");
            System.out.println("  [S] Salir del programa");
            System.out.print("  Opcion: ");

            String opcion = scanner.nextLine().trim().toUpperCase();

            if (opcion.equals("S")) {
                System.out.println("\n  Hasta luego.");
                break;
            }

            if (!opcion.equals("L")) {
                System.out.println("  Opcion no valida.");
                continue;
            }

            // ── Formulario de login ──────────────────────────────────────────
            System.out.print("\n  Usuario: ");
            String username = scanner.nextLine().trim();

            System.out.print("  Contrasena: ");
            String contrasena = scanner.nextLine();

            AuthService.ResultadoLogin resultado;
            try {
                resultado = authService.login(username, contrasena);
            } catch (IOException e) {
                System.err.println("  [ERROR] No se pudo procesar el login: " + e.getMessage());
                continue;
            }

            switch (resultado) {
                case USUARIO_NO_EXISTE -> System.out.println("\n  Usuario no encontrado.");
                case CONTRASENA_INCORRECTA -> System.out.println("\n  Contrasena incorrecta.");

                case EXITOSO_DEBE_CAMBIAR_CONTRASENA -> {
                    // La contrasena fue blanqueada por el admin: forzar cambio.
                    Usuario sesion = authService.getSesionActiva();
                    menuUsuario.forzarCambioContrasena(sesion);
                    menuUsuario.mostrar(sesion);
                }

                case EXITOSO -> {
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
     * Verifica si ya existe un administrador en el sistema.
     * Si no existe (primera ejecución), crea el administrador con credenciales por defecto.
     *
     * <p>El administrador por defecto se crea con contraseña {@value #ADMIN_CONTRASENA_DEFAULT}.
     * Se recomienda cambiarla en el primer login (aunque el sistema no lo obliga para el admin).
     *
     * @param repo repositorio de usuarios
     * @throws IOException si ocurre un error de lectura/escritura
     */
    private static void inicializarSistema(UsuarioRepository repo) throws IOException {
        if (repo.existeAdmin()) {
            return; // El sistema ya fue inicializado en una ejecucion anterior.
        }

        System.out.println("[INICIO] Primera ejecucion detectada.");
        System.out.println("[INICIO] Creando administrador por defecto...");

        String salt = PasswordUtil.generarSaltHex();
        String hash = PasswordUtil.hashear(ADMIN_CONTRASENA_DEFAULT, salt);

        Usuario admin = new Usuario(ADMIN_USERNAME, hash, salt, "", true);

        List<Usuario> lista = new ArrayList<>();
        lista.add(admin);
        repo.guardarTodos(lista);

        System.out.println("[INICIO] Administrador creado.");
        System.out.println("[INICIO] Usuario: " + ADMIN_USERNAME);
        System.out.println("[INICIO] Contrasena: " + ADMIN_CONTRASENA_DEFAULT);
        System.out.println("[INICIO] Por seguridad, cambie esta contrasena a traves del");
        System.out.println("[INICIO] menu de usuario una vez iniciada la sesion.");
        System.out.println();
    }
}
