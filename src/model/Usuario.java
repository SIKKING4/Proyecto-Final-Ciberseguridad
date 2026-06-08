package model;

/**
 * Representa un usuario del sistema de login.
 *
 * <p>Almacena las credenciales de forma segura: nunca la contraseña en texto
 * plano, solo el hash PBKDF2 y el salt aleatorio que se usó para generarlo.
 */
public class Usuario {

    private final String username;
    private String hashHex;   // hash PBKDF2 codificado en hexadecimal
    private String saltHex;   // salt aleatorio codificado en hexadecimal
    private String lastLogin; // ISO-8601, por ejemplo "2026-06-08T10:30:00"
    private final boolean isAdmin;

    /**
     * @param username  nombre de usuario (identificador único)
     * @param hashHex   hash PBKDF2 de la contraseña en hex
     * @param saltHex   salt usado para generar el hash, en hex
     * @param lastLogin fecha y hora del último login exitoso, o "" si nunca ha iniciado sesión
     * @param isAdmin   true solo para el usuario administrador
     */
    public Usuario(String username, String hashHex, String saltHex,
                   String lastLogin, boolean isAdmin) {
        this.username  = username;
        this.hashHex   = hashHex;
        this.saltHex   = saltHex;
        this.lastLogin = lastLogin;
        this.isAdmin   = isAdmin;
    }

    // ── Getters ──────────────────────────────────────────────────────────────

    public String getUsername()  { return username; }
    public String getHashHex()   { return hashHex; }
    public String getSaltHex()   { return saltHex; }
    public String getLastLogin() { return lastLogin; }
    public boolean isAdmin()     { return isAdmin; }

    // ── Setters (solo los campos mutables) ───────────────────────────────────

    /**
     * Actualiza el hash y el salt juntos.
     * Ambos deben cambiar simultáneamente al cambiar la contraseña,
     * porque el hash solo tiene sentido con el salt que se usó para crearlo.
     */
    public void setCredenciales(String hashHex, String saltHex) {
        this.hashHex = hashHex;
        this.saltHex = saltHex;
    }

    public void setLastLogin(String lastLogin) {
        this.lastLogin = lastLogin;
    }

    /**
     * Indica si el usuario tiene contraseña en blanco.
     * Se detecta comparando con el hash de la cadena vacía "".
     * Esto ocurre cuando el administrador blanquea la contraseña.
     */
    public boolean tieneContrasenaEnBlanco() {
        // El hash de "" con cualquier salt sera distinto al de una contrasena real.
        // Se verifica externamente desde AuthService usando PasswordUtil.verificar("", ...)
        return hashHex == null || hashHex.isEmpty();
    }

    @Override
    public String toString() {
        return "Usuario{username='" + username + "', isAdmin=" + isAdmin +
               ", lastLogin='" + lastLogin + "'}";
    }
}
