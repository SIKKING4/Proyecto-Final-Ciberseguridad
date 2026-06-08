package storage;

import model.Usuario;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Repositorio de usuarios: gestiona la lectura y escritura del archivo de persistencia.
 *
 * <p><b>Formato de cada línea en usuarios.txt:</b>
 * <pre>
 *   username:hashHex:saltHex:lastLogin:isAdmin
 * </pre>
 * Ejemplo:
 * <pre>
 *   admin:a3f9b2...:c1d4e5...:2026-06-08T10:30:00:true
 *   juan:9f2a1b...:d8e3c7...:2026-06-07T08:15:00:false
 * </pre>
 *
 * <p>Las contraseñas NUNCA se almacenan en texto plano. Solo se persiste el hash
 * PBKDF2 y el salt, ambos en hexadecimal.
 */
public class UsuarioRepository {

    // Separador de campos dentro de cada linea del archivo.
    private static final String SEPARADOR = ":";

    private final Path archivoPath;

    /**
     * @param rutaArchivo ruta al archivo usuarios.txt (se crea si no existe)
     */
    public UsuarioRepository(String rutaArchivo) {
        this.archivoPath = Paths.get(rutaArchivo);
    }

    /**
     * Carga todos los usuarios desde el archivo.
     *
     * @return lista de usuarios; vacía si el archivo no existe aún
     * @throws IOException si ocurre un error de lectura
     */
    public List<Usuario> cargarTodos() throws IOException {
        List<Usuario> usuarios = new ArrayList<>();

        if (!Files.exists(archivoPath)) {
            return usuarios; // Primera ejecucion: archivo aun no creado
        }

        List<String> lineas = Files.readAllLines(archivoPath, StandardCharsets.UTF_8);

        for (String linea : lineas) {
            linea = linea.trim();
            if (linea.isEmpty()) continue; // Ignorar lineas en blanco

            String[] partes = linea.split(SEPARADOR, 5); // maximo 5 partes
            if (partes.length != 5) {
                System.err.println("[ADVERTENCIA] Linea malformada ignorada: " + linea);
                continue;
            }

            String username  = partes[0];
            String hashHex   = partes[1];
            String saltHex   = partes[2];
            String lastLogin = partes[3];
            boolean isAdmin  = Boolean.parseBoolean(partes[4]);

            usuarios.add(new Usuario(username, hashHex, saltHex, lastLogin, isAdmin));
        }

        return usuarios;
    }

    /**
     * Persiste la lista completa de usuarios, sobreescribiendo el archivo.
     *
     * <p>Se sobreescribe el archivo completo en cada guardado. Para una aplicacion
     * educativa con pocos usuarios esto es suficiente y simple de entender.
     *
     * @param usuarios lista de usuarios a guardar
     * @throws IOException si ocurre un error de escritura
     */
    public void guardarTodos(List<Usuario> usuarios) throws IOException {
        List<String> lineas = new ArrayList<>();

        for (Usuario u : usuarios) {
            String linea = String.join(SEPARADOR,
                u.getUsername(),
                u.getHashHex(),
                u.getSaltHex(),
                u.getLastLogin(),
                String.valueOf(u.isAdmin())
            );
            lineas.add(linea);
        }

        Files.write(archivoPath, lineas, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    /**
     * Busca un usuario por nombre de usuario (case-sensitive).
     *
     * @param username nombre a buscar
     * @return el usuario encontrado, o null si no existe
     * @throws IOException si ocurre un error de lectura
     */
    public Usuario buscarPorUsername(String username) throws IOException {
        return cargarTodos().stream()
                .filter(u -> u.getUsername().equals(username))
                .findFirst()
                .orElse(null);
    }

    /**
     * Verifica si ya existe un administrador en el sistema.
     *
     * @return true si hay al menos un usuario con isAdmin=true
     * @throws IOException si ocurre un error de lectura
     */
    public boolean existeAdmin() throws IOException {
        return cargarTodos().stream().anyMatch(Usuario::isAdmin);
    }
}
