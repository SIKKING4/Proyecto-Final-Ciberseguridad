package service;

import crypto.PasswordUtil;
import model.Usuario;
import storage.UsuarioRepository;

import java.io.IOException;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Servicio con las operaciones exclusivas del administrador del sistema.
 *
 * <p>Estas operaciones solo deben ejecutarse cuando hay una sesión activa de
 * administrador. La verificación del rol se realiza en la capa de interfaz
 * ({@code MenuAdmin}) antes de llamar a estos métodos.</p>
 */
public class AdminService {

    private final UsuarioRepository repo;

    /**
     * @param repo repositorio para leer y modificar la lista de usuarios
     */
    public AdminService(UsuarioRepository repo) {
        this.repo = repo;
    }

    /**
     * Devuelve los nombres de todos los usuarios comunes registrados.
     *
     * <p>El administrador no aparece en esta lista porque sus operaciones
     * sobre él mismo se gestionan de forma separada.</p>
     *
     * @return lista de nombres de usuario (sin el administrador); puede estar vacía
     * @throws IOException si ocurre un error al leer el archivo
     */
    public List<String> listarUsuariosComunes() throws IOException {
        return repo.cargarTodos().stream()
                .filter(u -> !u.isAdmin())
                .map(Usuario::getUsername)
                .collect(Collectors.toList());
    }

    /**
     * Elimina un usuario del sistema de forma permanente.
     *
     * <p>No es posible eliminar al administrador, ya que el sistema requiere
     * que siempre haya uno. Si se intenta, se lanza una excepción.</p>
     *
     * @param username nombre del usuario a eliminar
     * @return {@code true} si el usuario existía y fue eliminado;
     *         {@code false} si no existe ningún usuario con ese nombre
     * @throws IOException              si ocurre un error al leer o escribir el archivo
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

        // Reconstruir la lista excluyendo al usuario que se quiere eliminar.
        List<Usuario> todos = repo.cargarTodos();
        List<Usuario> sinEliminado = todos.stream()
                .filter(u -> !u.getUsername().equals(username))
                .collect(Collectors.toList());

        repo.guardarTodos(sinEliminado);
        return true;
    }

    /**
     * Pone en blanco la contraseña de un usuario.
     *
     * <p>"Contraseña en blanco" significa que se almacena el hash de la
     * cadena vacía {@code ""}. La próxima vez que ese usuario inicie sesión
     * introduciendo una contraseña vacía, el sistema detectará esta situación
     * y le obligará a establecer una contraseña nueva antes de continuar.</p>
     *
     * <p>Se genera un salt nuevo para esta operación, de modo que el hash
     * almacenado sea diferente aunque la contraseña en blanco sea siempre la misma.</p>
     *
     * @param username nombre del usuario al que se le blanquea la contraseña
     * @return {@code true} si el usuario existía y fue actualizado;
     *         {@code false} si no existe ningún usuario con ese nombre
     * @throws IOException              si ocurre un error al leer o escribir el archivo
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

        // Generar un salt nuevo y calcular el hash de la cadena vacía "".
        String nuevoSalt = PasswordUtil.generarSaltHex();
        String hashVacio = PasswordUtil.hashear("", nuevoSalt);
        objetivo.setCredenciales(hashVacio, nuevoSalt);

        List<Usuario> todos = repo.cargarTodos();
        todos.replaceAll(u -> u.getUsername().equals(username) ? objetivo : u);
        repo.guardarTodos(todos);

        return true;
    }

    /**
     * Registra un nuevo usuario común en el sistema.
     *
     * <p>Se genera un salt aleatorio y se calcula el hash PBKDF2 de la contraseña
     * inicial. La contraseña en texto plano nunca se almacena.</p>
     *
     * @param username   nombre de usuario para el nuevo registro (debe ser único)
     * @param contrasena contraseña inicial en texto plano
     * @return {@code true} si el usuario fue creado;
     *         {@code false} si ya existe un usuario con ese nombre
     * @throws IOException si ocurre un error al leer o escribir el archivo
     */
    public boolean crearUsuario(String username, String contrasena) throws IOException {
        // Verificar que el nombre de usuario no esté ya en uso.
        if (repo.buscarPorUsername(username) != null) {
            return false;
        }

        String salt = PasswordUtil.generarSaltHex();
        String hash = PasswordUtil.hashear(contrasena, salt);

        // El campo lastLogin queda vacío porque el usuario aún no ha iniciado sesión.
        Usuario nuevo = new Usuario(username, hash, salt, "", false);

        List<Usuario> todos = repo.cargarTodos();
        todos.add(nuevo);
        repo.guardarTodos(todos);

        return true;
    }
}
