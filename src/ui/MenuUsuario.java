package ui;

import model.Usuario;
import service.AuthService;
import service.UserService;

import java.io.IOException;
import java.util.Scanner;

/**
 * Menú interactivo para usuarios comunes (no administradores).
 *
 * <p>Ofrece las dos operaciones disponibles para usuarios regulares:
 * consultar el último login y cambiar la contraseña.
 * Delega la lógica de negocio en {@link UserService}.
 */
public class MenuUsuario {

    private final UserService userService;
    private final AuthService authService;
    private final Scanner scanner;

    /**
     * @param userService servicio con las operaciones del usuario común
     * @param authService servicio de autenticación para el logout
     * @param scanner     scanner compartido de entrada estándar
     */
    public MenuUsuario(UserService userService, AuthService authService, Scanner scanner) {
        this.userService = userService;
        this.authService = authService;
        this.scanner     = scanner;
    }

    /**
     * Si la contraseña del usuario está en blanco (fue blanqueada por el admin),
     * obliga a establecer una nueva antes de mostrar el menú principal.
     *
     * @param usuario usuario autenticado que debe cambiar su contraseña
     */
    public void forzarCambioContrasena(Usuario usuario) {
        System.out.println("\n  ┌─────────────────────────────────────────────────┐");
        System.out.println("  │  Tu contraseña fue restablecida por el admin.   │");
        System.out.println("  │  Debes establecer una nueva contraseña ahora.   │");
        System.out.println("  └─────────────────────────────────────────────────┘");

        while (true) {
            System.out.print("\n  Nueva contraseña: ");
            String nueva = scanner.nextLine();

            System.out.print("  Confirmar contraseña: ");
            String confirmacion = scanner.nextLine();

            if (nueva.isEmpty()) {
                System.out.println("  La contraseña no puede estar vacia.");
                continue;
            }

            if (!nueva.equals(confirmacion)) {
                System.out.println("  Las contraseñas no coinciden. Intentelo nuevamente.");
                continue;
            }

            try {
                userService.forzarCambioContrasena(usuario.getUsername(), nueva);
                System.out.println("  Contraseña actualizada exitosamente.");
                break;
            } catch (IOException e) {
                System.err.println("  [ERROR] No se pudo guardar la contraseña: " + e.getMessage());
            }
        }
    }

    /**
     * Muestra el menú del usuario común en bucle hasta que elige cerrar sesión.
     *
     * @param usuario usuario autenticado con sesión activa
     */
    public void mostrar(Usuario usuario) {
        System.out.println("\n╔══════════════════════════════════════╗");
        System.out.println("║     PANEL DE USUARIO                 ║");
        System.out.println("╚══════════════════════════════════════╝");
        System.out.println("  Bienvenido, " + usuario.getUsername());

        boolean continuar = true;
        while (continuar) {
            System.out.println("\n┌─────────────────────────────────────┐");
            System.out.println("│  [1] Ver ultimo login               │");
            System.out.println("│  [2] Cambiar contrasena             │");
            System.out.println("│  [3] Cerrar sesion                  │");
            System.out.println("└─────────────────────────────────────┘");
            System.out.print("  Opcion: ");

            String opcion = scanner.nextLine().trim();

            try {
                switch (opcion) {
                    case "1" -> verUltimoLogin(usuario);
                    case "2" -> cambiarContrasena(usuario);
                    case "3" -> {
                        authService.logout();
                        System.out.println("\n  Sesion cerrada. Hasta luego.");
                        continuar = false;
                    }
                    default -> System.out.println("  Opcion no valida. Ingrese 1, 2 o 3.");
                }
            } catch (IOException e) {
                System.err.println("  [ERROR] Problema al acceder al archivo: " + e.getMessage());
            }
        }
    }

    // ── Opciones del menú ────────────────────────────────────────────────────

    private void verUltimoLogin(Usuario usuario) throws IOException {
        String lastLogin = userService.consultarUltimoLogin(usuario.getUsername());
        System.out.println("\n  Ultimo login: " + lastLogin);
    }

    private void cambiarContrasena(Usuario usuario) throws IOException {
        System.out.print("\n  Contrasena actual: ");
        String actual = scanner.nextLine();

        System.out.print("  Nueva contrasena: ");
        String nueva = scanner.nextLine();

        System.out.print("  Confirmar nueva contrasena: ");
        String confirmacion = scanner.nextLine();

        if (!nueva.equals(confirmacion)) {
            System.out.println("  Las contrasenas no coinciden. Operacion cancelada.");
            return;
        }

        UserService.ResultadoCambio resultado =
                userService.cambiarContrasena(usuario.getUsername(), actual, nueva);

        switch (resultado) {
            case EXITOSO ->
                System.out.println("  Contrasena cambiada exitosamente.");
            case CONTRASENA_ACTUAL_INCORRECTA ->
                System.out.println("  La contrasena actual es incorrecta.");
            case CONTRASENA_NUEVA_INVALIDA ->
                System.out.println("  La nueva contrasena no puede estar vacia.");
            case USUARIO_NO_ENCONTRADO ->
                System.out.println("  Error interno: usuario no encontrado.");
        }
    }
}
