package server;

import model.Usuario;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Gestiona las sesiones activas del servidor web.
 *
 * <p>Cada sesión es un token UUID aleatorio que se entrega al cliente
 * cuando hace login correctamente. El cliente lo incluye en cada petición
 * posterior como cabecera {@code X-Session-Token}.</p>
 *
 * <p>Las sesiones se guardan en memoria: al reiniciar el servidor todas
 * las sesiones expiran automáticamente.</p>
 */
public class SessionManager {

    /**
     * Mapa token → usuario. Se usa ConcurrentHashMap para soportar
     * múltiples peticiones simultáneas sin problemas de concurrencia.
     */
    private final Map<String, Usuario> sesiones = new ConcurrentHashMap<>();

    /**
     * Crea una nueva sesión para el usuario dado y devuelve su token.
     *
     * @param usuario usuario que acaba de autenticarse
     * @return token UUID único que identifica la sesión
     */
    public String crearSesion(Usuario usuario) {
        String token = UUID.randomUUID().toString();
        sesiones.put(token, usuario);
        return token;
    }

    /**
     * Devuelve el usuario asociado a un token de sesión.
     *
     * @param token token recibido del cliente
     * @return el usuario de la sesión, o {@code null} si el token no existe o es nulo
     */
    public Usuario obtenerUsuario(String token) {
        if (token == null || token.isBlank()) return null;
        return sesiones.get(token);
    }

    /**
     * Invalida una sesión. Después de esto el token ya no sirve.
     *
     * @param token token de la sesión a cerrar
     */
    public void cerrarSesion(String token) {
        if (token != null) sesiones.remove(token);
    }
}
