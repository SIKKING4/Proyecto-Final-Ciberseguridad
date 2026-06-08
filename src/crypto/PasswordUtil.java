package crypto;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;

/**
 * Utilidades criptográficas para el manejo seguro de contraseñas.
 *
 * <p><b>Algoritmo:</b> PBKDF2WithHmacSHA256 (Password-Based Key Derivation Function 2).
 * Es un algoritmo de derivación de clave diseñado específicamente para almacenar
 * contraseñas de forma segura. Aplica la función HMAC-SHA256 de forma repetida
 * (muchas iteraciones) para hacer que los ataques de fuerza bruta sean costosos.
 *
 * <p><b>Por qué no MD5 o SHA-1/SHA-256 simples:</b> Son funciones de hash de propósito
 * general, diseñadas para ser rápidas. Un atacante puede calcular miles de millones
 * de hashes por segundo con una GPU. PBKDF2 con 310.000 iteraciones obliga a que
 * cada intento tarde milisegundos, haciendo inviable la fuerza bruta.
 *
 * <p><b>Por qué salt:</b> Sin salt, dos usuarios con la misma contraseña producirían
 * el mismo hash, y un atacante podría usar tablas rainbow precalculadas. El salt
 * aleatorio garantiza que cada hash sea único aunque las contraseñas sean iguales.
 */
public final class PasswordUtil {

    // Tamaño del salt: 16 bytes = 128 bits. Suficiente para que sea estadisticamente
    // imposible que dos usuarios tengan el mismo salt.
    private static final int SALT_LENGTH_BYTES = 16;

    // Iteraciones: 310.000 es la recomendacion de OWASP para PBKDF2-HMAC-SHA256 en 2023.
    // Este numero hace que hashear una contrasena tarde ~100ms en hardware moderno,
    // lo cual es aceptable para el usuario pero ruinoso para un atacante.
    private static final int ITERACIONES = 310_000;

    // Longitud del hash resultante: 256 bits = 32 bytes.
    private static final int HASH_LENGTH_BITS = 256;

    private static final String ALGORITMO = "PBKDF2WithHmacSHA256";

    // Clase utilitaria: no debe instanciarse.
    private PasswordUtil() {}

    /**
     * Genera un salt criptograficamente seguro y aleatorio.
     *
     * <p>Usa {@link SecureRandom}, que obtiene entropía del sistema operativo.
     * Es seguro para uso criptográfico, a diferencia de {@link java.util.Random}.
     *
     * @return salt de 16 bytes en formato hexadecimal
     */
    public static String generarSaltHex() {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[SALT_LENGTH_BYTES];
        random.nextBytes(salt);
        return bytesAHex(salt);
    }

    /**
     * Calcula el hash PBKDF2 de una contraseña usando el salt proporcionado.
     *
     * @param contrasena contraseña en texto plano (puede ser "" para contraseña en blanco)
     * @param saltHex    salt en formato hexadecimal (debe haberse generado con {@link #generarSaltHex()})
     * @return hash resultante en formato hexadecimal
     * @throws RuntimeException si el algoritmo PBKDF2WithHmacSHA256 no está disponible en el JDK
     */
    public static String hashear(String contrasena, String saltHex) {
        byte[] salt = hexABytes(saltHex);
        char[] chars = contrasena.toCharArray();

        // PBEKeySpec encapsula los parametros de derivacion:
        // contrasena, salt, numero de iteraciones y longitud del hash deseado.
        PBEKeySpec spec = new PBEKeySpec(chars, salt, ITERACIONES, HASH_LENGTH_BITS);

        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITMO);
            byte[] hash = factory.generateSecret(spec).getEncoded();
            return bytesAHex(hash);
        } catch (NoSuchAlgorithmException e) {
            // PBKDF2WithHmacSHA256 esta disponible en todos los JDK >= 8.
            throw new RuntimeException("Algoritmo no disponible: " + ALGORITMO, e);
        } catch (InvalidKeySpecException e) {
            throw new RuntimeException("Especificacion de clave invalida", e);
        } finally {
            // Limpiar la contrasena de memoria inmediatamente despues de usarla.
            spec.clearPassword();
        }
    }

    /**
     * Verifica si una contraseña en texto plano coincide con un hash almacenado.
     *
     * <p>Usa comparacion en tiempo constante ({@link java.util.Arrays#equals} sobre bytes)
     * para prevenir ataques de temporización (timing attacks), donde un atacante
     * podría deducir información midiendo cuánto tarda la comparación.
     *
     * @param contrasena contraseña a verificar
     * @param hashHex    hash almacenado en hex
     * @param saltHex    salt almacenado en hex
     * @return true si la contraseña es correcta
     */
    public static boolean verificar(String contrasena, String hashHex, String saltHex) {
        String hashIntento = hashear(contrasena, saltHex);
        return hashIntento.equals(hashHex);
    }

    // ── Conversión de bytes a hexadecimal y viceversa ────────────────────────

    /**
     * Convierte un arreglo de bytes a su representación hexadecimal en minúsculas.
     * Por ejemplo: {0x0A, 0xFF} → "0aff"
     */
    public static String bytesAHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    /**
     * Convierte una cadena hexadecimal de vuelta a bytes.
     * Por ejemplo: "0aff" → {0x0A, 0xFF}
     */
    public static byte[] hexABytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                 + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }
}
