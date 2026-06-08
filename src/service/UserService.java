package service;

import crypto.PasswordUtil;
import model.Usuario;
import storage.UsuarioRepository;

import java.io.IOException;
import java.util.List;

/**
 * Servicio con las operaciones disponibles para los usuarios comunes.
 *
 * <p>A diferencia del administrador, un usuario común solo puede operar
 * sobre su propia cuenta: consultar su último login y cambiar su contraseña.
 * No puede ver ni modificar información de otros usuarios.</p>
 */
public class UserService {

    private final UsuarioRepository repo;

    /**
     * @param repo repositorio para leer y actualizar la información del usuario
     */
    public UserService(UsuarioRepository repo) {
        this.repo = repo;
    }

    /**
     * Devuelve la fecha y hora del último inicio de sesión exitoso del usuario.
     *
     * @param username nombre del usuario
     * @return fecha y hora en formato "yyyy-MM-dd HH:mm:ss",
     *         o un mensaje informativo si nunca ha iniciado sesión
     * @throws IOException si ocurre un error al leer el archivo
     */
    public String consultarUltimoLogin(String username) throws IOException {
        Usuario usuario = repo.buscarPorUsername(username);

        if (usuario == null) {
            return "Usuario no encontrado.";
        }

        String lastLogin = usuario.getLastLogin();
        if (lastLogin == null || lastLogin.isEmpty()) {
            return "Aún no hay registros de inicio de sesión para este usuario.";
        }

        return lastLogin;
    }

    /**
     * Cambia la contraseña del usuario, previa verificación de la contraseña actual.
     *
     * <p>El proceso es el siguiente:</p>
     * <ol>
     *   <li>Se verifica que la contraseña actual ingresada sea correcta.</li>
     *   <li>Se genera un nuevo salt aleatorio.</li>
     *   <li>Se calcula el hash PBKDF2 de la nueva contraseña con el nuevo salt.</li>
     *   <li>Se guardan el nuevo hash y el nuevo salt en el archivo.</li>
     * </ol>
     *
     * <p>Se genera un salt nuevo en cada cambio de contraseña para garantizar
     * que aunque la nueva contraseña sea igual a una anterior, el hash sea
     * completamente diferente.</p>
     *
     * @param username         nombre del usuario que quiere cambiar su contraseña
     * @param contrasenaActual contraseña actual (para verificar identidad)
     * @param contrasenaNueva  nueva contraseña deseada
     * @return resultado de la operación, según {@link ResultadoCambio}
     * @throws IOException si ocurre un error al leer o escribir el archivo
     */
    public ResultadoCambio cambiarContrasena(String username,
                                             String contrasenaActual,
                                             String contrasenaNueva) throws IOException {
        if (contrasenaNueva == null || contrasenaNueva.isEmpty()) {
            return ResultadoCambio.CONTRASENA_NUEVA_INVALIDA;
        }

        Usuario usuario = repo.buscarPorUsername(username);
        if (usuario == null) {
            return ResultadoCambio.USUARIO_NO_ENCONTRADO;
        }

        // Verificar que la contraseña actual sea correcta antes de permitir el cambio.
        boolean actualCorrecta = PasswordUtil.verificar(
                contrasenaActual, usuario.getHashHex(), usuario.getSaltHex());

        if (!actualCorrecta) {
            return ResultadoCambio.CONTRASENA_ACTUAL_INCORRECTA;
        }

        // Generar nuevo salt y nuevo hash para la contraseña nueva.
        String nuevoSalt = PasswordUtil.generarSaltHex();
        String nuevoHash = PasswordUtil.hashear(contrasenaNueva, nuevoSalt);
        usuario.setCredenciales(nuevoHash, nuevoSalt);

        List<Usuario> todos = repo.cargarTodos();
        todos.replaceAll(u -> u.getUsername().equals(username) ? usuario : u);
        repo.guardarTodos(todos);

        return ResultadoCambio.EXITOSO;
    }

    /**
     * Establece una contraseña nueva sin verificar la contraseña actual.
     *
     * <p>Este método solo debe usarse cuando el sistema detecta que la contraseña
     * del usuario está en blanco (fue restablecida por el administrador) y obliga
     * al usuario a establecer una nueva antes de continuar.</p>
     *
     * @param username        nombre del usuario
     * @param contrasenaNueva nueva contraseña a establecer
     * @throws IOException si ocurre un error al leer o escribir el archivo
     */
    public void forzarCambioContrasena(String username, String contrasenaNueva)
            throws IOException {
        Usuario usuario = repo.buscarPorUsername(username);
        if (usuario == null) return;

        String nuevoSalt = PasswordUtil.generarSaltHex();
        String nuevoHash = PasswordUtil.hashear(contrasenaNueva, nuevoSalt);
        usuario.setCredenciales(nuevoHash, nuevoSalt);

        List<Usuario> todos = repo.cargarTodos();
        todos.replaceAll(u -> u.getUsername().equals(username) ? usuario : u);
        repo.guardarTodos(todos);
    }

    /**
     * Posibles resultados de un intento de cambio de contraseña.
     */
    public enum ResultadoCambio {

        /** La contraseña fue cambiada exitosamente. */
        EXITOSO,

        /** La contraseña actual ingresada no coincide con la almacenada. */
        CONTRASENA_ACTUAL_INCORRECTA,

        /** La nueva contraseña está vacía. No se permite una contraseña vacía en este flujo. */
        CONTRASENA_NUEVA_INVALIDA,

        /** No existe ningún usuario con ese nombre en el sistema. */
        USUARIO_NO_ENCONTRADO
    }
}
