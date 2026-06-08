package service;

import crypto.PasswordUtil;
import model.Usuario;
import storage.UsuarioRepository;

import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Servicio de autenticación: gestiona el proceso de login, logout y la sesión activa.
 *
 * <p>Este servicio es el único lugar del sistema donde se compara una contraseña
 * ingresada por el usuario con el hash almacenado. Ningún otro servicio realiza
 * esta comparación directamente.</p>
 *
 * <p>Al hacer login exitoso, se actualiza automáticamente la fecha y hora del
 * último acceso ({@code lastLogin}) antes de abrir la sesión.</p>
 */
public class AuthService {

    /** Formato de fecha y hora para el campo lastLogin. */
    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final UsuarioRepository repo;

    /**
     * Usuario que tiene la sesión abierta en este momento.
     * Es {@code null} cuando nadie ha iniciado sesión.
     */
    private Usuario sesionActiva;

    /**
     * @param repo repositorio para leer credenciales y guardar el lastLogin actualizado
     */
    public AuthService(UsuarioRepository repo) {
        this.repo = repo;
    }

    /**
     * Intenta autenticar al usuario con las credenciales proporcionadas.
     *
     * <p>El proceso de autenticación es el siguiente:</p>
     * <ol>
     *   <li>Se busca el usuario en el archivo por su nombre.</li>
     *   <li>Se recalcula el hash PBKDF2 de la contraseña ingresada usando el salt
     *       almacenado y se compara con el hash guardado.</li>
     *   <li>Si coincide, se actualiza {@code lastLogin} y se abre la sesión.</li>
     *   <li>Si la contraseña era en blanco (el admin la blanqueó), se avisa para
     *       que la interfaz obligue al usuario a establecer una nueva.</li>
     * </ol>
     *
     * @param username   nombre de usuario ingresado
     * @param contrasena contraseña ingresada en texto plano
     * @return uno de los valores de {@link ResultadoLogin} según el resultado
     * @throws IOException si ocurre un error al leer o guardar el archivo
     */
    public ResultadoLogin login(String username, String contrasena) throws IOException {
        Usuario usuario = repo.buscarPorUsername(username);

        if (usuario == null) {
            return ResultadoLogin.USUARIO_NO_EXISTE;
        }

        // Se verifica la contraseña recalculando el hash con el mismo salt almacenado
        // y comparando el resultado con el hash guardado en el archivo.
        boolean esCorrecta = PasswordUtil.verificar(
                contrasena, usuario.getHashHex(), usuario.getSaltHex());

        if (!esCorrecta) {
            return ResultadoLogin.CONTRASENA_INCORRECTA;
        }

        // Credenciales correctas: actualizar la fecha de último acceso.
        usuario.setLastLogin(LocalDateTime.now().format(FORMATO_FECHA));
        List<Usuario> todos = repo.cargarTodos();
        todos.replaceAll(u -> u.getUsername().equals(username) ? usuario : u);
        repo.guardarTodos(todos);

        this.sesionActiva = usuario;

        // Verificar si la contraseña actual es la cadena vacía "".
        // Esto ocurre cuando el administrador blanqueó la contraseña del usuario.
        // En ese caso, se indica que debe establecer una nueva contraseña antes de continuar.
        boolean contrasenaEnBlanco = PasswordUtil.verificar(
                "", usuario.getHashHex(), usuario.getSaltHex());

        if (contrasenaEnBlanco) {
            return ResultadoLogin.EXITOSO_DEBE_CAMBIAR_CONTRASENA;
        }

        return ResultadoLogin.EXITOSO;
    }

    /**
     * Cierra la sesión del usuario activo.
     */
    public void logout() {
        this.sesionActiva = null;
    }

    /**
     * Devuelve el usuario que tiene la sesión activa.
     *
     * @return el usuario autenticado, o {@code null} si no hay sesión abierta
     */
    public Usuario getSesionActiva() {
        return sesionActiva;
    }

    /**
     * Indica si actualmente hay un usuario con sesión abierta.
     *
     * @return {@code true} si hay un usuario autenticado
     */
    public boolean haySesionActiva() {
        return sesionActiva != null;
    }

    /**
     * Posibles resultados de un intento de login.
     */
    public enum ResultadoLogin {

        /** Credenciales correctas. La sesión fue abierta con normalidad. */
        EXITOSO,

        /**
         * Credenciales correctas, pero la contraseña es la cadena vacía
         * porque el administrador la blanqueó. El usuario debe establecer
         * una nueva contraseña antes de poder usar el sistema.
         */
        EXITOSO_DEBE_CAMBIAR_CONTRASENA,

        /** No existe ningún usuario registrado con ese nombre. */
        USUARIO_NO_EXISTE,

        /** El nombre de usuario existe pero la contraseña ingresada es incorrecta. */
        CONTRASENA_INCORRECTA
    }
}
