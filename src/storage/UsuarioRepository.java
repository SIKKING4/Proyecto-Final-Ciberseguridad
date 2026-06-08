package storage;

import model.Usuario;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Clase encargada de leer y guardar los usuarios en el archivo de persistencia.
 *
 * <p>El archivo {@code usuarios.txt} tiene una línea por usuario, con los campos
 * separados por el carácter {@code |}. Ejemplo del formato:</p>
 *
 * <pre>
 * admin|4e4420ba753f...|e36098ebac08...|2026-06-08 14:26:24|true
 * juan|9f2a1bd8c3e1...|a7f209dc4b12...|2026-06-07 09:15:00|false
 * </pre>
 *
 * <p>Los campos en orden son: {@code username}, {@code hashHex}, {@code saltHex},
 * {@code lastLogin} y {@code isAdmin}.</p>
 *
 * <p>Las contraseñas nunca aparecen en el archivo. Solo se almacena el hash
 * PBKDF2 y el salt, ambos en formato hexadecimal.</p>
 */
public class UsuarioRepository {

    /**
     * Separador de campos dentro de cada línea del archivo.
     * Se usa "|" y no ":" porque el campo lastLogin contiene ":" en la hora (ej. 14:30:00),
     * lo que causaría que el split partiera mal la línea.
     */
    private static final String SEPARADOR = "|";

    /** Ruta al archivo donde se guardan los usuarios. */
    private final Path rutaArchivo;

    /**
     * Crea el repositorio apuntando a la ruta indicada.
     * El archivo se crea automáticamente cuando se guarden usuarios por primera vez.
     *
     * @param rutaArchivo ruta al archivo {@code usuarios.txt}
     */
    public UsuarioRepository(String rutaArchivo) {
        this.rutaArchivo = Paths.get(rutaArchivo);
    }

    /**
     * Carga y devuelve la lista completa de usuarios desde el archivo.
     *
     * <p>Si el archivo aún no existe (primera ejecución), devuelve una lista vacía
     * sin lanzar ningún error.</p>
     *
     * @return lista de todos los usuarios registrados; vacía si el archivo no existe
     * @throws IOException si ocurre un error al leer el archivo
     */
    public List<Usuario> cargarTodos() throws IOException {
        List<Usuario> usuarios = new ArrayList<>();

        // Si el archivo no existe todavía, no hay usuarios registrados aún.
        if (!Files.exists(rutaArchivo)) {
            return usuarios;
        }

        List<String> lineas = Files.readAllLines(rutaArchivo, StandardCharsets.UTF_8);

        for (String linea : lineas) {
            linea = linea.trim();

            // Ignorar líneas vacías que puedan existir en el archivo.
            if (linea.isEmpty()) continue;

            // Se esperan exactamente 5 campos por línea.
            // Se usa Pattern.quote() para que "|" se trate como carácter literal
            // y no como operador "OR" de expresiones regulares.
            String[] campos = linea.split(java.util.regex.Pattern.quote(SEPARADOR), 5);
            if (campos.length != 5) {
                System.err.println("[ADVERTENCIA] Línea con formato incorrecto, se ignora: " + linea);
                continue;
            }

            String  username  = campos[0];
            String  hashHex   = campos[1];
            String  saltHex   = campos[2];
            String  lastLogin = campos[3];
            boolean isAdmin   = Boolean.parseBoolean(campos[4]);

            usuarios.add(new Usuario(username, hashHex, saltHex, lastLogin, isAdmin));
        }

        return usuarios;
    }

    /**
     * Guarda la lista completa de usuarios en el archivo, reemplazando el contenido anterior.
     *
     * <p>Se sobreescribe el archivo completo en cada operación de guardado.
     * Para el tamaño de datos de este proyecto (pocos usuarios) es la solución
     * más simple y fácil de entender.</p>
     *
     * @param usuarios lista de usuarios a guardar
     * @throws IOException si ocurre un error al escribir el archivo
     */
    public void guardarTodos(List<Usuario> usuarios) throws IOException {
        List<String> lineas = new ArrayList<>();

        for (Usuario u : usuarios) {
            // Construir la línea uniendo los campos con el separador ":".
            String linea = String.join(SEPARADOR,
                u.getUsername(),
                u.getHashHex(),
                u.getSaltHex(),
                u.getLastLogin(),
                String.valueOf(u.isAdmin())
            );
            lineas.add(linea);
        }

        // CREATE crea el archivo si no existe; TRUNCATE_EXISTING borra el contenido previo.
        Files.write(rutaArchivo, lineas, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    /**
     * Busca un usuario por su nombre de usuario (distingue mayúsculas y minúsculas).
     *
     * @param username nombre del usuario a buscar
     * @return el usuario encontrado, o {@code null} si no existe ninguno con ese nombre
     * @throws IOException si ocurre un error al leer el archivo
     */
    public Usuario buscarPorUsername(String username) throws IOException {
        return cargarTodos().stream()
                .filter(u -> u.getUsername().equals(username))
                .findFirst()
                .orElse(null);
    }

    /**
     * Indica si ya existe un administrador registrado en el sistema.
     * Se usa al iniciar el programa para saber si es la primera ejecución.
     *
     * @return {@code true} si hay al menos un usuario con rol de administrador
     * @throws IOException si ocurre un error al leer el archivo
     */
    public boolean existeAdmin() throws IOException {
        return cargarTodos().stream().anyMatch(Usuario::isAdmin);
    }
}
