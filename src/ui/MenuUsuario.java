package ui;

import model.Usuario;
import service.AuthService;
import service.UserService;

import java.io.IOException;
import java.util.Scanner;

/**
 * Menú interactivo para usuarios comunes (no administradores).
 *
 * <p>Ofrece las dos operaciones disponibles para un usuario regular:
 * consultar el último inicio de sesión y cambiar su contraseña.
 * Toda la lógica de negocio se delega en {@link UserService}.</p>
 */
public class MenuUsuario {

    private final UserService userService;
    private final AuthService authService;
    private final Scanner     scanner;

    /**
     * @param userService servicio con las operaciones del usuario común
     * @param authService servicio de autenticación para gestionar el logout
     * @param scanner     lector de entrada del teclado (compartido con Main)
     */
    public MenuUsuario(UserService userService, AuthService authService, Scanner scanner) {
        this.userService = userService;
        this.authService = authService;
        this.scanner     = scanner;
    }

    /**
     * Obliga al usuario a establecer una nueva contraseña.
     *
     * <p>Se llama cuando el sistema detecta que la contraseña del usuario
     * está en blanco, porque el administrador la reinició. El usuario no puede
     * continuar hasta que establezca una nueva contraseña válida.</p>
     *
     * @param usuario usuario autenticado que debe cambiar su contraseña
     */
    public void forzarCambioContrasena(Usuario usuario) {
        System.out.println("\n  ┌──────────────────────────────────────────────────┐");
        System.out.println("  │  Tu contraseña fue restablecida por el admin.    │");
        System.out.println("  │  Debes establecer una nueva contraseña ahora.    │");
        System.out.println("  └──────────────────────────────────────────────────┘");

        while (true) {
            System.out.print("\n  Nueva contraseña: ");
            String nueva = scanner.nextLine();

            System.out.print("  Confirmar contraseña: ");
            String confirmacion = scanner.nextLine();

            if (nueva.isEmpty()) {
                System.out.println("  La contraseña no puede estar vacía. Inténtalo de nuevo.");
                continue;
            }

            if (!nueva.equals(confirmacion)) {
                System.out.println("  Las contraseñas no coinciden. Inténtalo de nuevo.");
                continue;
            }

            try {
                userService.forzarCambioContrasena(usuario.getUsername(), nueva);
                System.out.println("  Contraseña actualizada correctamente.");
                break;
            } catch (IOException e) {
                System.err.println("  [ERROR] No se pudo guardar la nueva contraseña: " + e.getMessage());
            }
        }
    }

    /**
     * Muestra el panel del usuario y procesa las opciones seleccionadas.
     *
     * @param usuario usuario autenticado con la sesión activa
     */
    public void mostrar(Usuario usuario) {
        System.out.println("\n╔══════════════════════════════════════╗");
        System.out.println("║          PANEL DE USUARIO            ║");
        System.out.println("╚══════════════════════════════════════╝");
        System.out.println("  Bienvenido, " + usuario.getUsername());

        boolean continuar = true;
        while (continuar) {
            System.out.println("\n┌─────────────────────────────────────┐");
            System.out.println("│  [1] Ver último inicio de sesión    │");
            System.out.println("│  [2] Cambiar contraseña             │");
            System.out.println("│  [3] Cerrar sesión                  │");
            System.out.println("└─────────────────────────────────────┘");
            System.out.print("  Opción: ");

            String opcion = scanner.nextLine().trim();

            try {
                switch (opcion) {
                    case "1" -> verUltimoLogin(usuario);
                    case "2" -> cambiarContrasena(usuario);
                    case "3" -> {
                        authService.logout();
                        System.out.println("\n  Sesión cerrada. Hasta luego.");
                        continuar = false;
                    }
                    default -> System.out.println("  Opción no válida. Ingrese 1, 2 o 3.");
                }
            } catch (IOException e) {
                System.err.println("  [ERROR] No se pudo acceder al archivo de usuarios: " + e.getMessage());
            }
        }
    }

    // ── Opciones del menú ────────────────────────────────────────────────────

    /** Muestra la fecha y hora del último inicio de sesión exitoso. */
    private void verUltimoLogin(Usuario usuario) throws IOException {
        String lastLogin = userService.consultarUltimoLogin(usuario.getUsername());
        System.out.println("\n  Último inicio de sesión: " + lastLogin);
    }

    /** Solicita la contraseña actual y la nueva, y realiza el cambio si todo es correcto. */
    private void cambiarContrasena(Usuario usuario) throws IOException {
        System.out.print("\n  Contraseña actual: ");
        String actual = scanner.nextLine();

        System.out.print("  Nueva contraseña: ");
        String nueva = scanner.nextLine();

        System.out.print("  Confirmar nueva contraseña: ");
        String confirmacion = scanner.nextLine();

        if (!nueva.equals(confirmacion)) {
            System.out.println("  Las contraseñas no coinciden. Operación cancelada.");
            return;
        }

        UserService.ResultadoCambio resultado =
                userService.cambiarContrasena(usuario.getUsername(), actual, nueva);

        switch (resultado) {
            case EXITOSO ->
                    System.out.println("  Contraseña cambiada exitosamente.");
            case CONTRASENA_ACTUAL_INCORRECTA ->
                    System.out.println("  La contraseña actual ingresada es incorrecta.");
            case CONTRASENA_NUEVA_INVALIDA ->
                    System.out.println("  La nueva contraseña no puede estar vacía.");
            case USUARIO_NO_ENCONTRADO ->
                    System.out.println("  Error interno: no se encontró el usuario en el sistema.");
        }
    }
}
