package crypto;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;

/**
 * Clase utilitaria para el manejo seguro de contraseñas mediante criptografía.
 *
 * <p>Utiliza el algoritmo PBKDF2WithHmacSHA256, diseñado específicamente para
 * almacenar contraseñas de forma segura. A diferencia de funciones como MD5 o
 * SHA-256 simples (que están diseñadas para ser rápidas), PBKDF2 aplica la
 * función HMAC-SHA256 de forma repetida miles de veces, lo que hace que
 * calcular un hash tarde varios milisegundos. Esto es insignificante para un
 * usuario haciendo login, pero hace inviable un ataque de fuerza bruta donde
 * un atacante necesita probar millones de contraseñas.</p>
 *
 * <p><b>¿Por qué se usa salt?</b> El salt es un valor aleatorio que se agrega
 * a la contraseña antes de hashearla. Sin salt, dos usuarios con la misma
 * contraseña tendrían el mismo hash, y un atacante podría usar tablas de hashes
 * precalculados (tablas rainbow). Con salt único por usuario, cada hash es
 * diferente aunque las contraseñas sean iguales.</p>
 */
public final class PasswordUtil {

    /**
     * Tamaño del salt en bytes.
     * 16 bytes = 128 bits, suficiente para garantizar que dos usuarios
     * nunca tengan el mismo salt por casualidad.
     */
    private static final int TAMANIO_SALT_BYTES = 16;

    /**
     * Número de iteraciones de PBKDF2.
     * Valor recomendado por OWASP en 2023 para PBKDF2-HMAC-SHA256.
     * A mayor número de iteraciones, más costoso es el ataque de fuerza bruta.
     */
    private static final int ITERACIONES = 310_000;

    /**
     * Longitud del hash resultante en bits.
     * Se elige 256 bits porque coincide con el tamaño de salida de SHA-256,
     * la función subyacente de PBKDF2WithHmacSHA256.
     */
    private static final int LONGITUD_HASH_BITS = 256;

    /** Nombre del algoritmo tal como lo reconoce la API de Java. */
    private static final String ALGORITMO = "PBKDF2WithHmacSHA256";

    // Clase de utilidades: no se debe crear instancias de ella.
    private PasswordUtil() {}

    /**
     * Genera un salt aleatorio y criptográficamente seguro.
     *
     * <p>Usa {@link SecureRandom}, que obtiene entropía real del sistema operativo.
     * Es importante no usar {@link java.util.Random} para esto, ya que no es
     * adecuado para propósitos criptográficos.</p>
     *
     * @return salt de 16 bytes representado como cadena hexadecimal
     */
    public static String generarSaltHex() {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[TAMANIO_SALT_BYTES];
        random.nextBytes(salt);
        return bytesAHex(salt);
    }

    /**
     * Calcula el hash PBKDF2 de una contraseña usando el salt indicado.
     *
     * <p>Este método es el corazón de la seguridad del sistema. Internamente,
     * {@code PBEKeySpec} le indica a Java los parámetros de derivación:
     * la contraseña, el salt, el número de iteraciones y la longitud deseada.
     * Luego {@code SecretKeyFactory} ejecuta el algoritmo PBKDF2.</p>
     *
     * @param contrasena contraseña en texto plano (puede ser "" para contraseña en blanco)
     * @param saltHex    salt en hexadecimal, generado con {@link #generarSaltHex()}
     * @return hash resultante representado como cadena hexadecimal
     * @throws RuntimeException si el JDK no tiene disponible PBKDF2WithHmacSHA256
     *                          (no ocurre en JDK 8 o superior)
     */
    public static String hashear(String contrasena, String saltHex) {
        byte[] salt = hexABytes(saltHex);

        // PBEKeySpec encapsula todos los parámetros que necesita PBKDF2:
        // la contraseña como arreglo de chars, el salt, las iteraciones y el tamaño del hash.
        PBEKeySpec spec = new PBEKeySpec(
                contrasena.toCharArray(), salt, ITERACIONES, LONGITUD_HASH_BITS);

        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITMO);
            byte[] hash = factory.generateSecret(spec).getEncoded();
            return bytesAHex(hash);

        } catch (NoSuchAlgorithmException e) {
            // PBKDF2WithHmacSHA256 está disponible en todos los JDK desde la versión 8.
            throw new RuntimeException("Algoritmo no disponible en este JDK: " + ALGORITMO, e);

        } catch (InvalidKeySpecException e) {
            throw new RuntimeException("Los parámetros de derivación de clave son inválidos.", e);

        } finally {
            // Se borra la contraseña de memoria inmediatamente después de usarla,
            // para que no quede expuesta en caso de un volcado de memoria (heap dump).
            spec.clearPassword();
        }
    }

    /**
     * Verifica si una contraseña coincide con un hash almacenado.
     *
     * <p>Para verificar, se recalcula el hash usando la misma contraseña candidata
     * y el mismo salt almacenado, y se compara con el hash guardado. Si coinciden,
     * la contraseña es correcta.</p>
     *
     * @param contrasena contraseña a verificar (en texto plano)
     * @param hashHex    hash almacenado en hexadecimal
     * @param saltHex    salt almacenado en hexadecimal
     * @return {@code true} si la contraseña es correcta, {@code false} si no lo es
     */
    public static boolean verificar(String contrasena, String hashHex, String saltHex) {
        String hashDelIntento = hashear(contrasena, saltHex);
        return hashDelIntento.equals(hashHex);
    }

    // ── Conversión entre bytes y hexadecimal ─────────────────────────────────

    /**
     * Convierte un arreglo de bytes a su representación hexadecimal en minúsculas.
     * Ejemplo: {0x0A, 0xFF} → "0aff"
     *
     * @param bytes arreglo de bytes a convertir
     * @return cadena hexadecimal
     */
    public static String bytesAHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    /**
     * Convierte una cadena hexadecimal de vuelta a un arreglo de bytes.
     * Ejemplo: "0aff" → {0x0A, 0xFF}
     *
     * @param hex cadena hexadecimal (debe tener longitud par)
     * @return arreglo de bytes equivalente
     */
    public static byte[] hexABytes(String hex) {
        int longitud = hex.length();
        byte[] datos = new byte[longitud / 2];
        for (int i = 0; i < longitud; i += 2) {
            datos[i / 2] = (byte) (
                (Character.digit(hex.charAt(i), 16) << 4) +
                 Character.digit(hex.charAt(i + 1), 16)
            );
        }
        return datos;
    }
}
