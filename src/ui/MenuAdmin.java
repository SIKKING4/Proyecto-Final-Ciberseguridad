package ui;

import model.Usuario;
import service.AdminService;
import service.AuthService;

import java.io.IOException;
import java.util.List;
import java.util.Scanner;

/**
 * Menú interactivo exclusivo del administrador.
 *
 * <p>Muestra las opciones disponibles en un bucle hasta que el administrador
 * elige cerrar sesión. Delega toda la lógica de negocio en {@link AdminService}.
 */
public class MenuAdmin {

    private final AdminService adminService;
    private final AuthService authService;
    private final Scanner scanner;

    /**
     * @param adminService servicio con las operaciones del administrador
     * @param authService  servicio de autenticación para el logout
     * @param scanner      scanner compartido de entrada estándar
     */
    public MenuAdmin(AdminService adminService, AuthService authService, Scanner scanner) {
        this.adminService = adminService;
        this.authService  = authService;
        this.scanner      = scanner;
    }

    /**
     * Muestra el menú del administrador en bucle hasta que elige salir.
     *
     * @param admin usuario administrador con sesión activa
     */
    public void mostrar(Usuario admin) {
        System.out.println("\n╔══════════════════════════════════════╗");
        System.out.println("║     PANEL DE ADMINISTRADOR           ║");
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
            System.out.print("  Opcion: ");

            String opcion = scanner.nextLine().trim();

            try {
                switch (opcion) {
                    case "1" -> listarUsuarios();
                    case "2" -> crearUsuario();
                    case "3" -> eliminarUsuario();
                    case "4" -> blanquearContrasena();
                    case "5" -> {
                        authService.logout();
                        System.out.println("\n  Sesion cerrada. Hasta luego.");
                        continuar = false;
                    }
                    default  -> System.out.println("  Opcion no valida. Ingrese un numero del 1 al 5.");
                }
            } catch (IOException e) {
                System.err.println("  [ERROR] Problema al acceder al archivo: " + e.getMessage());
            }
        }
    }

    // ── Opciones del menú ────────────────────────────────────────────────────

    private void listarUsuarios() throws IOException {
        List<String> usuarios = adminService.listarUsuariosComunes();

        if (usuarios.isEmpty()) {
            System.out.println("\n  No hay usuarios comunes registrados.");
            return;
        }

        System.out.println("\n  Usuarios registrados (" + usuarios.size() + "):");
        for (int i = 0; i < usuarios.size(); i++) {
            System.out.printf("    %d. %s%n", i + 1, usuarios.get(i));
        }
    }

    private void crearUsuario() throws IOException {
        System.out.print("\n  Nombre de usuario: ");
        String username = scanner.nextLine().trim();

        if (username.isEmpty()) {
            System.out.println("  El nombre de usuario no puede estar vacio.");
            return;
        }

        if (username.contains(":")) {
            System.out.println("  El nombre de usuario no puede contener el caracter ':'.");
            return;
        }

        System.out.print("  Contrasena inicial: ");
        String contrasena = scanner.nextLine();

        if (contrasena.isEmpty()) {
            System.out.println("  La contrasena inicial no puede estar vacia.");
            return;
        }

        boolean creado = adminService.crearUsuario(username, contrasena);
        if (creado) {
            System.out.println("  Usuario '" + username + "' creado exitosamente.");
        } else {
            System.out.println("  Ya existe un usuario con ese nombre.");
        }
    }

    private void eliminarUsuario() throws IOException {
        List<String> usuarios = adminService.listarUsuariosComunes();
        if (usuarios.isEmpty()) {
            System.out.println("\n  No hay usuarios comunes para eliminar.");
            return;
        }

        System.out.print("\n  Nombre del usuario a eliminar: ");
        String username = scanner.nextLine().trim();

        System.out.print("  ¿Confirmar eliminacion de '" + username + "'? (s/n): ");
        String confirmacion = scanner.nextLine().trim().toLowerCase();

        if (!confirmacion.equals("s")) {
            System.out.println("  Operacion cancelada.");
            return;
        }

        try {
            boolean eliminado = adminService.eliminarUsuario(username);
            if (eliminado) {
                System.out.println("  Usuario '" + username + "' eliminado.");
            } else {
                System.out.println("  No se encontro un usuario con ese nombre.");
            }
        } catch (IllegalArgumentException e) {
            System.out.println("  Error: " + e.getMessage());
        }
    }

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
                System.out.println("  Contrasena de '" + username + "' blanqueada.");
                System.out.println("  El usuario debera establecer una nueva contrasena en su proximo login.");
            } else {
                System.out.println("  No se encontro un usuario con ese nombre.");
            }
        } catch (IllegalArgumentException e) {
            System.out.println("  Error: " + e.getMessage());
        }
    }
}
