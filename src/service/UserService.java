package service;

import crypto.PasswordUtil;
import model.Usuario;
import storage.UsuarioRepository;

import java.io.IOException;
import java.util.List;

/**
 * Servicio con las operaciones disponibles para los usuarios comunes.
 *
 * <p>A diferencia del {@link AdminService}, estas operaciones solo afectan
 * al propio usuario autenticado, nunca a otros usuarios.
 */
public class UserService {

    private final UsuarioRepository repo;

    /**
     * @param repo repositorio de usuarios para leer y persistir cambios
     */
    public UserService(UsuarioRepository repo) {
        this.repo = repo;
    }

    /**
     * Consulta la última fecha y hora de login del usuario.
     *
     * @param username nombre del usuario
     * @return fecha/hora del último login en formato "yyyy-MM-dd HH:mm:ss",
     *         o un mensaje indicando que nunca ha iniciado sesión
     * @throws IOException si ocurre un error de lectura
     */
    public String consultarUltimoLogin(String username) throws IOException {
        Usuario usuario = repo.buscarPorUsername(username);

        if (usuario == null) {
            return "Usuario no encontrado.";
        }

        String lastLogin = usuario.getLastLogin();
        if (lastLogin == null || lastLogin.isEmpty()) {
            return "Este usuario nunca ha iniciado sesion anteriormente.";
        }

        return lastLogin;
    }

    /**
     * Cambia la contraseña del usuario autenticado.
     *
     * <p>El proceso completo es:
     * <ol>
     *   <li>Verificar que la contraseña actual sea correcta (o que sea la contraseña
     *       en blanco si fue blanqueada por el admin).</li>
     *   <li>Generar un nuevo salt aleatorio.</li>
     *   <li>Calcular el hash PBKDF2 de la nueva contraseña con el nuevo salt.</li>
     *   <li>Persistir el nuevo hash y salt en el archivo.</li>
     * </ol>
     *
     * <p>Se genera un salt nuevo en cada cambio de contraseña para garantizar
     * que el mismo password nunca produzca el mismo hash.
     *
     * @param username          nombre del usuario
     * @param contrasenaActual  contraseña actual para verificar identidad
     * @param contrasenaNueva   nueva contraseña a establecer
     * @return resultado de la operacion
     * @throws IOException si ocurre un error de lectura/escritura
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

        // Verificar que la contrasena actual sea correcta antes de permitir el cambio.
        boolean actualCorrecta = PasswordUtil.verificar(
                contrasenaActual, usuario.getHashHex(), usuario.getSaltHex());

        if (!actualCorrecta) {
            return ResultadoCambio.CONTRASENA_ACTUAL_INCORRECTA;
        }

        // Nuevo salt + nuevo hash para la nueva contrasena.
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
     * <p>Solo debe usarse cuando el sistema detecta que la contraseña actual
     * está en blanco (el admin la blanqueó) y obliga al usuario a establecer una.
     *
     * @param username       nombre del usuario
     * @param contrasenaNueva nueva contraseña a establecer
     * @throws IOException si ocurre un error de lectura/escritura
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
     * Resultados posibles de un cambio de contraseña.
     */
    public enum ResultadoCambio {
        /** La contraseña fue cambiada exitosamente. */
        EXITOSO,
        /** La contraseña actual ingresada no coincide con la almacenada. */
        CONTRASENA_ACTUAL_INCORRECTA,
        /** La nueva contraseña está vacía o es nula. */
        CONTRASENA_NUEVA_INVALIDA,
        /** El usuario no existe. */
        USUARIO_NO_ENCONTRADO
    }
}
