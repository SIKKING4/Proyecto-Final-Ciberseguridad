package service;

import crypto.PasswordUtil;
import model.Usuario;
import storage.UsuarioRepository;

import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Servicio de autenticación: gestiona el login, logout y la sesión activa.
 *
 * <p>Es el único punto del sistema donde se valida una contraseña contra el hash
 * almacenado. Ningún otro servicio accede directamente a los hashes.
 */
public class AuthService {

    // Formato de fecha/hora para lastLogin. ISO-8601 local sin zona horaria.
    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final UsuarioRepository repo;

    // Usuario que tiene sesion abierta actualmente. null = nadie ha iniciado sesion.
    private Usuario sesionActiva;

    /**
     * @param repo repositorio de usuarios para leer y persistir cambios de login
     */
    public AuthService(UsuarioRepository repo) {
        this.repo = repo;
    }

    /**
     * Intenta autenticar a un usuario con su nombre y contraseña.
     *
     * <p>Si las credenciales son correctas, actualiza {@code lastLogin} y
     * abre la sesión. Si la contraseña está en blanco, el login es exitoso
     * pero se devuelve {@link ResultadoLogin#EXITOSO_DEBE_CAMBIAR_CONTRASENA}
     * para que la interfaz fuerce el cambio antes de mostrar el menú.
     *
     * @param username   nombre de usuario
     * @param contrasena contraseña en texto plano
     * @return resultado del intento de login
     * @throws IOException si ocurre un error al leer o guardar el archivo
     */
    public ResultadoLogin login(String username, String contrasena) throws IOException {
        Usuario usuario = repo.buscarPorUsername(username);

        if (usuario == null) {
            return ResultadoLogin.USUARIO_NO_EXISTE;
        }

        // Verificar la contrasena usando PBKDF2: se recalcula el hash con el
        // mismo salt almacenado y se compara con el hash guardado.
        boolean credencialesCorrectas = PasswordUtil.verificar(
                contrasena, usuario.getHashHex(), usuario.getSaltHex());

        if (!credencialesCorrectas) {
            return ResultadoLogin.CONTRASENA_INCORRECTA;
        }

        // Actualizar lastLogin con la hora actual antes de abrir la sesion.
        String ahora = LocalDateTime.now().format(FORMATO_FECHA);
        usuario.setLastLogin(ahora);

        List<Usuario> todos = repo.cargarTodos();
        todos.replaceAll(u -> u.getUsername().equals(username) ? usuario : u);
        repo.guardarTodos(todos);

        this.sesionActiva = usuario;

        // Si la contrasena actual es la cadena vacia, el admin la blanqueo:
        // el usuario debe establecer una nueva antes de continuar.
        boolean contrasenaEnBlanco = PasswordUtil.verificar("", usuario.getHashHex(), usuario.getSaltHex());
        if (contrasenaEnBlanco) {
            return ResultadoLogin.EXITOSO_DEBE_CAMBIAR_CONTRASENA;
        }

        return ResultadoLogin.EXITOSO;
    }

    /**
     * Cierra la sesión activa.
     */
    public void logout() {
        this.sesionActiva = null;
    }

    /**
     * @return el usuario con sesión activa, o null si no hay sesión
     */
    public Usuario getSesionActiva() {
        return sesionActiva;
    }

    /**
     * Verifica si hay una sesión abierta actualmente.
     *
     * @return true si hay un usuario autenticado
     */
    public boolean haySesionActiva() {
        return sesionActiva != null;
    }

    /**
     * Resultados posibles de un intento de login.
     */
    public enum ResultadoLogin {
        /** Credenciales correctas, sesion abierta. */
        EXITOSO,
        /** Credenciales correctas pero la contrasena esta en blanco: debe cambiarla. */
        EXITOSO_DEBE_CAMBIAR_CONTRASENA,
        /** El nombre de usuario no existe en el sistema. */
        USUARIO_NO_EXISTE,
        /** El nombre de usuario existe pero la contrasena es incorrecta. */
        CONTRASENA_INCORRECTA
    }
}
