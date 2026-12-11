<?php
/**
 * Plugin Name: SecureGlut
 * Description: Lightweight WordPress security: login protection, firewall, hardening, security headers, activity log and core file integrity scan, in a clean dashboard.
 * Version:     1.0.0
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * Author:      AppGlut
 * Author URI:  https://appglut.com
 * License:     GPL-2.0-or-later
 * Text Domain: secureglut
 *
 * @package SecureGlut
 */

defined( 'ABSPATH' ) || exit;

define( 'SECUREGLUT_VERSION', '1.0.0' );
define( 'SECUREGLUT_FILE', __FILE__ );
define( 'SECUREGLUT_DIR', plugin_dir_path( __FILE__ ) );
define( 'SECUREGLUT_URL', plugin_dir_url( __FILE__ ) );
define( 'SECUREGLUT_BASENAME', plugin_basename( __FILE__ ) );
// Version of the hooks that add-ons (SecureGlut Pro) build on. See plugin-features/EXTENDING.md.
define( 'SECUREGLUT_EXTEND_API', 1 );

foreach ( array( 'utils', 'settings', 'db', 'log', 'hardening', 'login', 'firewall', 'headers', 'integrity', 'ui', 'pages', 'admin' ) as $secureglut_file ) {
	require_once SECUREGLUT_DIR . 'includes/class-secureglut-' . $secureglut_file . '.php';
}
unset( $secureglut_file );

register_activation_hook( __FILE__, array( 'SecureGlut_DB', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'SecureGlut_DB', 'deactivate' ) );

/**
 * Is SecureGlut Pro active? Filterable so a licence layer can decide instead.
 *
 * @return bool
 */
function secureglut_is_pro() {
	if ( ! function_exists( 'is_plugin_active' ) ) {
		include_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	return (bool) apply_filters( 'secureglut_is_pro', is_plugin_active( 'secureglut-pro/secureglut-pro.php' ) );
}

/**
 * Boot every module. The firewall runs first so blocked requests stop early.
 *
 * @return void
 */
function secureglut_boot() {
	SecureGlut_DB::maybe_upgrade();

	/**
	 * SecureGlut is loaded: add-ons (SecureGlut Pro) register their hooks here, before any module
	 * reads a setting. Declare settings with the `secureglut_settings_schema` filter first.
	 *
	 * @param int $api SECUREGLUT_EXTEND_API.
	 */
	do_action( 'secureglut_loaded', SECUREGLUT_EXTEND_API );

	SecureGlut_Firewall::init();
	SecureGlut_Hardening::init();
	SecureGlut_Login::init();
	SecureGlut_Headers::init();
	SecureGlut_Log::init();
	SecureGlut_Integrity::init();
	SecureGlut_Admin::init();
}
add_action( 'plugins_loaded', 'secureglut_boot', 5 );

