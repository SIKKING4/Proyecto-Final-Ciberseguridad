package service;

import crypto.PasswordUtil;
import model.Usuario;
import storage.UsuarioRepository;

import java.io.IOException;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Servicio con las operaciones exclusivas del administrador.
 *
 * <p>Todas las operaciones de este servicio requieren que la sesión activa
 * corresponda a un usuario administrador. La verificación de permisos
 * se hace en la capa de UI antes de llamar a estos métodos.
 */
public class AdminService {

    private final UsuarioRepository repo;

    /**
     * @param repo repositorio de usuarios para leer y persistir cambios
     */
    public AdminService(UsuarioRepository repo) {
        this.repo = repo;
    }

    /**
     * Retorna los nombres de todos los usuarios no-administradores registrados.
     *
     * <p>El administrador no aparece en esta lista porque no tiene sentido
     * que el admin se "gestione" a sí mismo desde este menú.
     *
     * @return lista de nombres de usuario (puede estar vacía si no hay usuarios comunes)
     * @throws IOException si ocurre un error de lectura
     */
    public List<String> listarUsuariosComunes() throws IOException {
        return repo.cargarTodos().stream()
                .filter(u -> !u.isAdmin())
                .map(Usuario::getUsername)
                .collect(Collectors.toList());
    }

    /**
     * Elimina un usuario del sistema por su nombre.
     *
     * <p>No se puede eliminar al administrador. Si se intenta, se lanza una
     * excepción para evitar dejar el sistema sin administrador.
     *
     * @param username nombre del usuario a eliminar
     * @return true si el usuario existía y fue eliminado; false si no existía
     * @throws IOException              si ocurre un error de lectura/escritura
     * @throws IllegalArgumentException si se intenta eliminar al administrador
     */
    public boolean eliminarUsuario(String username) throws IOException {
        Usuario objetivo = repo.buscarPorUsername(username);

        if (objetivo == null) {
            return false;
        }

        if (objetivo.isAdmin()) {
            throw new IllegalArgumentException(
                "No se puede eliminar al administrador del sistema.");
        }

        List<Usuario> todos = repo.cargarTodos();
        List<Usuario> actualizado = todos.stream()
                .filter(u -> !u.getUsername().equals(username))
                .collect(Collectors.toList());

        repo.guardarTodos(actualizado);
        return true;
    }

    /**
     * Pone en blanco la contraseña de un usuario.
     *
     * <p>"En blanco" significa que se genera un nuevo salt y se almacena
     * el hash de la cadena vacía {@code ""}. La próxima vez que ese usuario
     * inicie sesión (con contraseña vacía), el sistema le exigirá establecer
     * una nueva contraseña antes de continuar.
     *
     * @param username nombre del usuario al que se le blanquea la contraseña
     * @return true si el usuario existía y fue actualizado; false si no existía
     * @throws IOException              si ocurre un error de lectura/escritura
     * @throws IllegalArgumentException si se intenta blanquear la contraseña del admin
     */
    public boolean blanquearContrasena(String username) throws IOException {
        Usuario objetivo = repo.buscarPorUsername(username);

        if (objetivo == null) {
            return false;
        }

        if (objetivo.isAdmin()) {
            throw new IllegalArgumentException(
                "No se puede blanquear la contraseña del administrador.");
        }

        // Generar nuevo salt y hashear la cadena vacia "".
        // Salt nuevo cada vez para que el hash sea distinto aunque la contrasena sea la misma.
        String nuevoSalt = PasswordUtil.generarSaltHex();
        String hashVacio = PasswordUtil.hashear("", nuevoSalt);

        objetivo.setCredenciales(hashVacio, nuevoSalt);

        List<Usuario> todos = repo.cargarTodos();
        todos.replaceAll(u -> u.getUsername().equals(username) ? objetivo : u);
        repo.guardarTodos(todos);

        return true;
    }

    /**
     * Crea un nuevo usuario común en el sistema.
     *
     * @param username    nombre de usuario (debe ser único)
     * @param contrasena  contraseña inicial en texto plano
     * @return true si fue creado; false si ya existía un usuario con ese nombre
     * @throws IOException si ocurre un error de lectura/escritura
     */
    public boolean crearUsuario(String username, String contrasena) throws IOException {
        if (repo.buscarPorUsername(username) != null) {
            return false; // Ya existe
        }

        String salt = PasswordUtil.generarSaltHex();
        String hash = PasswordUtil.hashear(contrasena, salt);

        Usuario nuevo = new Usuario(username, hash, salt, "", false);

        List<Usuario> todos = repo.cargarTodos();
        todos.add(nuevo);
        repo.guardarTodos(todos);

        return true;
    }
}
