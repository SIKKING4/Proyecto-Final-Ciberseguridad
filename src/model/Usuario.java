package model;

/**
 * Representa un usuario del sistema de autenticación.
 *
 * <p>Esta clase guarda la información de cada usuario. Lo más importante es
 * que la contraseña <b>nunca se almacena en texto plano</b>. En su lugar se
 * guardan dos valores:</p>
 * <ul>
 *   <li><b>hashHex:</b> el resultado de aplicar PBKDF2 a la contraseña junto con el salt.</li>
 *   <li><b>saltHex:</b> un valor aleatorio único por usuario, necesario para
 *       recalcular el hash al momento de verificar el login.</li>
 * </ul>
 */
public class Usuario {

    /** Nombre de usuario. Es el identificador único dentro del sistema. */
    private final String username;

    /** Hash PBKDF2 de la contraseña, en formato hexadecimal. */
    private String hashHex;

    /** Salt aleatorio usado para generar el hash, en formato hexadecimal. */
    private String saltHex;

    /**
     * Fecha y hora del último login exitoso, en formato "yyyy-MM-dd HH:mm:ss".
     * Cadena vacía si el usuario nunca ha iniciado sesión.
     */
    private String lastLogin;

    /**
     * Indica si este usuario es el administrador del sistema.
     * Solo puede haber un administrador y no puede ser eliminado.
     */
    private final boolean isAdmin;

    /**
     * Crea un nuevo usuario con todos sus datos.
     *
     * @param username  nombre de usuario único
     * @param hashHex   hash PBKDF2 de la contraseña en hexadecimal
     * @param saltHex   salt usado para generar el hash, en hexadecimal
     * @param lastLogin fecha y hora del último login, o "" si nunca ha iniciado sesión
     * @param isAdmin   {@code true} solo para el administrador del sistema
     */
    public Usuario(String username, String hashHex, String saltHex,
                   String lastLogin, boolean isAdmin) {
        this.username  = username;
        this.hashHex   = hashHex;
        this.saltHex   = saltHex;
        this.lastLogin = lastLogin;
        this.isAdmin   = isAdmin;
    }

    // ── Métodos de acceso (getters) ───────────────────────────────────────────

    public String getUsername()  { return username; }
    public String getHashHex()   { return hashHex; }
    public String getSaltHex()   { return saltHex; }
    public String getLastLogin() { return lastLogin; }
    public boolean isAdmin()     { return isAdmin; }

    // ── Métodos de modificación (setters) ────────────────────────────────────

    /**
     * Actualiza el hash y el salt de la contraseña al mismo tiempo.
     *
     * <p>Siempre deben actualizarse juntos porque el hash solo tiene sentido
     * con el salt que se usó para calcularlo. Si se cambia uno sin el otro,
     * el login dejaría de funcionar.</p>
     *
     * @param hashHex nuevo hash PBKDF2 en hexadecimal
     * @param saltHex nuevo salt en hexadecimal
     */
    public void setCredenciales(String hashHex, String saltHex) {
        this.hashHex = hashHex;
        this.saltHex = saltHex;
    }

    /**
     * Actualiza la fecha y hora del último login exitoso.
     *
     * @param lastLogin fecha y hora en formato "yyyy-MM-dd HH:mm:ss"
     */
    public void setLastLogin(String lastLogin) {
        this.lastLogin = lastLogin;
    }

    @Override
    public String toString() {
        return "Usuario { username='" + username + "', admin=" + isAdmin +
               ", ultimoLogin='" + lastLogin + "' }";
    }
}
