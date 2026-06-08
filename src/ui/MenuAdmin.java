package ui;

import model.Usuario;
import service.AdminService;
import service.AuthService;

import java.io.IOException;
import java.util.List;
import java.util.Scanner;

/**
 * Menú interactivo del administrador.
 *
 * <p>Muestra las opciones disponibles en un bucle y delega la lógica de
 * negocio en {@link AdminService}. El bucle continúa hasta que el
 * administrador elige la opción de cerrar sesión.</p>
 */
public class MenuAdmin {

    private final AdminService adminService;
    private final AuthService  authService;
    private final Scanner      scanner;

    /**
     * @param adminService servicio con las operaciones del administrador
     * @param authService  servicio de autenticación para gestionar el logout
     * @param scanner      lector de entrada del teclado (compartido con Main)
     */
    public MenuAdmin(AdminService adminService, AuthService authService, Scanner scanner) {
        this.adminService = adminService;
        this.authService  = authService;
        this.scanner      = scanner;
    }

    /**
     * Muestra el panel del administrador y procesa las opciones seleccionadas.
     *
     * @param admin usuario administrador con la sesión activa
     */
    public void mostrar(Usuario admin) {
        System.out.println("\n╔══════════════════════════════════════╗");
        System.out.println("║       PANEL DE ADMINISTRADOR         ║");
        System.out.println("╚══════════════════════════════════════╝");
        System.out.println("  Bienvenido, " + admin.getUsername());

        boolean continuar = true;
        while (continuar) {
            System.out.println("\n┌─────────────────────────────────────┐");
            System.out.println("│  [1] Listar usuarios                │");
            System.out.println("│  [2] Crear usuario                  │");
            System.out.println("│  [3] Eliminar usuario               │");
            System.out.println("│  [4] Blanquear contraseña           │");
            System.out.println("│  [5] Cerrar sesión                  │");
            System.out.println("└─────────────────────────────────────┘");
            System.out.print("  Opción: ");

            String opcion = scanner.nextLine().trim();

            try {
                switch (opcion) {
                    case "1" -> listarUsuarios();
                    case "2" -> crearUsuario();
                    case "3" -> eliminarUsuario();
                    case "4" -> blanquearContrasena();
                    case "5" -> {
                        authService.logout();
                        System.out.println("\n  Sesión cerrada. Hasta luego.");
                        continuar = false;
                    }
                    default -> System.out.println("  Opción no válida. Ingrese un número del 1 al 5.");
                }
            } catch (IOException e) {
                System.err.println("  [ERROR] No se pudo acceder al archivo de usuarios: " + e.getMessage());
            }
        }
    }

    // ── Opciones del menú ────────────────────────────────────────────────────

    /** Muestra todos los usuarios comunes registrados en el sistema. */
    private void listarUsuarios() throws IOException {
        List<String> usuarios = adminService.listarUsuariosComunes();

        if (usuarios.isEmpty()) {
            System.out.println("\n  No hay usuarios comunes registrados en el sistema.");
            return;
        }

        System.out.println("\n  Usuarios registrados (" + usuarios.size() + "):");
        for (int i = 0; i < usuarios.size(); i++) {
            System.out.printf("    %d. %s%n", i + 1, usuarios.get(i));
        }
    }

    /** Solicita los datos del nuevo usuario y lo registra en el sistema. */
    private void crearUsuario() throws IOException {
        System.out.print("\n  Nombre de usuario: ");
        String username = scanner.nextLine().trim();

        if (username.isEmpty()) {
            System.out.println("  El nombre de usuario no puede estar vacío.");
            return;
        }

        // El carácter ":" es el separador del archivo; no puede ser parte del username.
        if (username.contains(":")) {
            System.out.println("  El nombre de usuario no puede contener el carácter ':'.");
            return;
        }

        System.out.print("  Contraseña inicial: ");
        String contrasena = scanner.nextLine();

        if (contrasena.isEmpty()) {
            System.out.println("  La contraseña inicial no puede estar vacía.");
            return;
        }

        boolean creado = adminService.crearUsuario(username, contrasena);

        if (creado) {
            System.out.println("  Usuario '" + username + "' creado exitosamente.");
        } else {
            System.out.println("  Ya existe un usuario con el nombre '" + username + "'.");
        }
    }

    /** Solicita confirmación y elimina un usuario del sistema. */
    private void eliminarUsuario() throws IOException {
        List<String> usuarios = adminService.listarUsuariosComunes();

        if (usuarios.isEmpty()) {
            System.out.println("\n  No hay usuarios comunes para eliminar.");
            return;
        }

        System.out.print("\n  Nombre del usuario a eliminar: ");
        String username = scanner.nextLine().trim();

        System.out.print("  ¿Confirmar eliminación de '" + username + "'? (s/n): ");
        String confirmacion = scanner.nextLine().trim().toLowerCase();

        if (!confirmacion.equals("s")) {
            System.out.println("  Operación cancelada.");
            return;
        }

        try {
            boolean eliminado = adminService.eliminarUsuario(username);

            if (eliminado) {
                System.out.println("  Usuario '" + username + "' eliminado correctamente.");
            } else {
                System.out.println("  No se encontró ningún usuario con el nombre '" + username + "'.");
            }
        } catch (IllegalArgumentException e) {
            System.out.println("  Error: " + e.getMessage());
        }
    }

    /** Restablece a vacío la contraseña de un usuario para que la cambie en su próximo login. */
    private void blanquearContrasena() throws IOException {
        List<String> usuarios = adminService.listarUsuariosComunes();

        if (usuarios.isEmpty()) {
            System.out.println("\n  No hay usuarios comunes registrados.");
            return;
        }

        System.out.print("\n  Nombre del usuario: ");
        String username = scanner.nextLine().trim();

        try {
            boolean blanqueada = adminService.blanquearContrasena(username);

            if (blanqueada) {
                System.out.println("  Contraseña de '" + username + "' restablecida a vacío.");
                System.out.println("  El usuario deberá establecer una nueva contraseña en su próximo inicio de sesión.");
            } else {
                System.out.println("  No se encontró ningún usuario con el nombre '" + username + "'.");
            }
        } catch (IllegalArgumentException e) {
            System.out.println("  Error: " + e.getMessage());
        }
    }
}
