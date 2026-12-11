<?php
defined( 'ABSPATH' ) || exit;

/**
 * Hardening switches. PHP-level ones apply on every request; server-level ones write .htaccess (Apache/LiteSpeed).
 */
class SecureGlut_Hardening {

	const MARKER = 'SecureGlut';

	/**
	 * @return void
	 */
	public static function init() {
		$s = SecureGlut_Settings::all();

		if ( $s['hd_file_editor'] && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}
		if ( $s['hd_xmlrpc'] ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
			add_filter(
				'wp_headers',
				static function ( $headers ) {
					unset( $headers['X-Pingback'] );
					return $headers;
				}
			);
		}
		if ( $s['hd_wp_version'] ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'strip_ver' ), 20 );
			add_filter( 'script_loader_src', array( __CLASS__, 'strip_ver' ), 20 );
		}
		if ( $s['hd_user_enum'] ) {
			add_action( 'init', array( __CLASS__, 'block_author_scan' ), 1 );
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_user_endpoints' ) );
		}
		if ( $s['hd_login_errors'] ) {
			add_filter( 'login_errors', array( __CLASS__, 'generic_login_error' ) );
		}
		if ( $s['hd_app_passwords'] ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
	}

	/**
	 * Remove ?ver=<WordPress version> from asset URLs.
	 *
	 * @param string $src URL.
	 * @return string
	 */
	public static function strip_ver( $src ) {
		global $wp_version;
		return ( is_string( $src ) && false !== strpos( $src, 'ver=' . $wp_version ) ) ? remove_query_arg( 'ver', $src ) : $src;
	}

	/** Visitors cannot list users with ?author=N. */
	public static function block_author_scan() {
		if ( is_admin() || is_user_logged_in() || empty( $_GET['author'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification
			return;
		}
		if ( preg_match( '/^\d+$/', (string) wp_unslash( $_GET['author'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/**
	 * Hide the REST user list from visitors.
	 *
	 * @param array $endpoints Endpoints.
	 * @return array
	 */
	public static function hide_user_endpoints( $endpoints ) {
		if ( ! is_user_logged_in() ) {
			unset( $endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
		}
		return $endpoints;
	}

	/**
	 * One message for every login failure.
	 *
	 * @param string $error Error HTML.
	 * @return string
	 */
	public static function generic_login_error( $error ) {
		global $errors;
		if ( is_wp_error( $errors ) && in_array( $errors->get_error_code(), array( 'secureglut_locked', 'secureglut_2fa', 'secureglut_2fa_required' ), true ) ) {
			return $error;
		}
		return $error ? __( '<strong>Error:</strong> the username or password is incorrect.', 'secureglut' ) : $error;
	}

	/* ── .htaccess ────────────────────────────────────────────────────────── */

	/**
	 * Rules for the site root .htaccess.
	 *
	 * @return string[]
	 */
	public static function root_rules() {
		$rules = array();
		if ( SecureGlut_Settings::get( 'hd_dir_browsing' ) ) {
			$rules[] = 'Options -Indexes';
		}
		if ( SecureGlut_Settings::get( 'hd_sensitive_files' ) ) {
			array_push(
				$rules,
				'<FilesMatch "^(wp-config\.php|wp-config-sample\.php|\.env|\.htpasswd|debug\.log|readme\.html|license\.txt|\.git.*)$">',
				'<IfModule mod_authz_core.c>',
				'Require all denied',
				'</IfModule>',
				'<IfModule !mod_authz_core.c>',
				'Order allow,deny',
				'Deny from all',
				'</IfModule>',
				'</FilesMatch>'
			);
		}
		return $rules;
	}

	/**
	 * Rules for uploads/.htaccess (no PHP execution).
	 *
	 * @return string[]
	 */
	public static function uploads_rules() {
		if ( ! SecureGlut_Settings::get( 'hd_php_uploads' ) ) {
			return array();
		}
		return array(
			'<FilesMatch "\.(php|phtml|php[0-9]|phar|pht)$">',
			'<IfModule mod_authz_core.c>',
			'Require all denied',
			'</IfModule>',
			'<IfModule !mod_authz_core.c>',
			'Order allow,deny',
			'Deny from all',
			'</IfModule>',
			'</FilesMatch>',
		);
	}

	/**
	 * Write the .htaccess rules for the current settings. Returns false when files are not writable.
	 *
	 * @return bool
	 */
	public static function sync_htaccess() {
		if ( ! SecureGlut_Utils::is_apache() ) {
			return false;
		}
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/file.php';

		$ok      = true;
		$root    = trailingslashit( get_home_path() ) . '.htaccess';
		$uploads = wp_get_upload_dir();
		$up_file = trailingslashit( $uploads['basedir'] ) . '.htaccess';

		$ok = self::write( $root, self::root_rules() ) && $ok;
		if ( is_dir( $uploads['basedir'] ) ) {
			$ok = self::write( $up_file, self::uploads_rules() ) && $ok;
		}
		return $ok;
	}

	/**
	 * Write (or clear) our marked block in a file.
	 *
	 * @param string   $file  Path.
	 * @param string[] $rules Lines; empty removes the block.
	 * @return bool
	 */
	private static function write( $file, array $rules ) {
		if ( ! $rules && ! file_exists( $file ) ) {
			return true;
		}
		if ( ( file_exists( $file ) && ! wp_is_writable( $file ) ) || ( ! file_exists( $file ) && ! wp_is_writable( dirname( $file ) ) ) ) {
			return false;
		}
		return (bool) insert_with_markers( $file, self::MARKER, $rules );
	}

	/**
	 * Remove both blocks (on deactivation).
	 *
	 * @return void
	 */
	public static function remove_htaccess() {
		if ( ! SecureGlut_Utils::is_apache() ) {
			return;
		}
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/file.php';
		$uploads = wp_get_upload_dir();
		self::write( trailingslashit( get_home_path() ) . '.htaccess', array() );
		self::write( trailingslashit( $uploads['basedir'] ) . '.htaccess', array() );
	}
}
