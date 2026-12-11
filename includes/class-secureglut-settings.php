<?php
defined( 'ABSPATH' ) || exit;

/**
 * Settings storage. One option, `secureglut_settings`; every key is declared in schema().
 * Add-ons declare their own keys with the `secureglut_settings_schema` filter.
 */
class SecureGlut_Settings {

	const OPTION = 'secureglut_settings';

	/** @var array|null */
	private static $cache = null;

	/**
	 * Setting definitions. type: bool | int | string | text | list | select | color | email.
	 *
	 * @return array
	 */
	public static function schema() {
		$schema = array(
			// Login protection.
			'login_limit'        => array( 'type' => 'bool', 'default' => true ),
			'login_max_attempts' => array( 'type' => 'int', 'default' => 5, 'min' => 2, 'max' => 50 ),
			'login_window'       => array( 'type' => 'int', 'default' => 15, 'min' => 1, 'max' => 1440 ),
			'login_lockout'      => array( 'type' => 'int', 'default' => 15, 'min' => 1, 'max' => 10080 ),
			'login_progressive'  => array( 'type' => 'bool', 'default' => true ),
			'login_honeypot'     => array( 'type' => 'bool', 'default' => true ),
			'login_notify'       => array( 'type' => 'bool', 'default' => false ),
			// Firewall.
			'fw_enabled'         => array( 'type' => 'bool', 'default' => true ),
			'fw_bad_queries'     => array( 'type' => 'bool', 'default' => true ),
			'fw_long_uri'        => array( 'type' => 'bool', 'default' => true ),
			'fw_methods'         => array( 'type' => 'bool', 'default' => true ),
			'fw_bad_agents'      => array( 'type' => 'bool', 'default' => true ),
			'fw_agent_list'      => array( 'type' => 'list', 'default' => "sqlmap\nnikto\nacunetix\nhavij\nnessus\nw3af\nmasscan" ),
			'fw_blocklist'       => array( 'type' => 'list', 'default' => '', 'validate' => 'ip' ),
			'fw_allowlist'       => array( 'type' => 'list', 'default' => '', 'validate' => 'ip' ),
			// Hardening.
			'hd_file_editor'     => array( 'type' => 'bool', 'default' => true ),
			'hd_xmlrpc'          => array( 'type' => 'bool', 'default' => false ),
			'hd_wp_version'      => array( 'type' => 'bool', 'default' => true ),
			'hd_user_enum'       => array( 'type' => 'bool', 'default' => true ),
			'hd_login_errors'    => array( 'type' => 'bool', 'default' => true ),
			'hd_app_passwords'   => array( 'type' => 'bool', 'default' => false ),
			'hd_dir_browsing'    => array( 'type' => 'bool', 'default' => true ),
			'hd_php_uploads'     => array( 'type' => 'bool', 'default' => false ),
			'hd_sensitive_files' => array( 'type' => 'bool', 'default' => true ),
			// Headers.
			'hdr_frame'          => array( 'type' => 'select', 'default' => 'SAMEORIGIN', 'options' => array( '', 'SAMEORIGIN', 'DENY' ) ),
			'hdr_nosniff'        => array( 'type' => 'bool', 'default' => true ),
			'hdr_referrer'       => array( 'type' => 'select', 'default' => 'strict-origin-when-cross-origin', 'options' => array( '', 'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin' ) ),
			'hdr_xss'            => array( 'type' => 'bool', 'default' => false ),
			'hdr_hide_powered'   => array( 'type' => 'bool', 'default' => true ),
			// Activity log.
			'log_retention_days' => array( 'type' => 'int', 'default' => 30, 'min' => 1, 'max' => 365 ),
			'log_events'         => array( 'type' => 'bool', 'default' => true ),
			// General.
			'alert_email'        => array( 'type' => 'email', 'default' => '' ),
			'ip_header'          => array( 'type' => 'select', 'default' => 'REMOTE_ADDR', 'options' => array( 'REMOTE_ADDR', 'HTTP_X_FORWARDED_FOR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP' ) ),
			'admin_accent'       => array( 'type' => 'color', 'default' => '' ),
			'delete_on_uninstall' => array( 'type' => 'bool', 'default' => false ),
		);

		/**
		 * Add-ons declare their settings here.
		 *
		 * @param array $schema Key => definition.
		 */
		return apply_filters( 'secureglut_settings_schema', $schema );
	}

	/**
	 * All stored values merged over defaults.
	 *
	 * @return array
	 */
	public static function all() {
		if ( null === self::$cache ) {
			$stored = get_option( self::OPTION, array() );
			$stored = is_array( $stored ) ? $stored : array();
			$out    = array();
			foreach ( self::schema() as $key => $def ) {
				$out[ $key ] = array_key_exists( $key, $stored ) ? $stored[ $key ] : $def['default'];
			}
			self::$cache = $out;
		}
		return self::$cache;
	}

	/**
	 * One setting.
	 *
	 * @param string $key Key.
	 * @return mixed
	 */
	public static function get( $key ) {
		$all = self::all();
		return array_key_exists( $key, $all ) ? $all[ $key ] : null;
	}

	/**
	 * A "list" setting as an array of non-empty lines.
	 *
	 * @param string $key Key.
	 * @return string[]
	 */
	public static function get_list( $key ) {
		$value = (string) self::get( $key );
		return array_values( array_filter( array_map( 'trim', preg_split( '/\R/', $value ) ), 'strlen' ) );
	}

	/**
	 * Sanitize one value according to its definition.
	 *
	 * @param array $def   Definition.
	 * @param mixed $value Raw value.
	 * @return mixed
	 */
	public static function sanitize( array $def, $value ) {
		switch ( $def['type'] ) {
			case 'bool':
				return ! empty( $value ) && '0' !== $value && 'false' !== $value;
			case 'int':
				$value = (int) $value;
				$min   = isset( $def['min'] ) ? $def['min'] : PHP_INT_MIN;
				$max   = isset( $def['max'] ) ? $def['max'] : PHP_INT_MAX;
				return max( $min, min( $max, $value ) );
			case 'select':
				$value = sanitize_text_field( (string) $value );
				return in_array( $value, $def['options'], true ) ? $value : $def['default'];
			case 'color':
				$color = sanitize_hex_color( (string) $value );
				return $color ? $color : '';
			case 'email':
				return sanitize_email( (string) $value );
			case 'text':
				return sanitize_textarea_field( (string) $value );
			case 'list':
				$lines = array_unique( array_filter( array_map( 'sanitize_text_field', preg_split( '/\R/', (string) $value ) ), 'strlen' ) );
				if ( isset( $def['validate'] ) && 'ip' === $def['validate'] ) {
					$lines = array_filter( $lines, array( 'SecureGlut_Utils', 'valid_ip_entry' ) );
				}
				return implode( "\n", $lines );
			default:
				return sanitize_text_field( (string) $value );
		}
	}

	/**
	 * Save values. Only keys declared in the schema are written; other stored keys are kept.
	 *
	 * @param array $values Key => raw value.
	 * @return void
	 */
	public static function update( array $values ) {
		$schema = self::schema();
		$stored = get_option( self::OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();
		foreach ( $values as $key => $value ) {
			if ( isset( $schema[ $key ] ) ) {
				$stored[ $key ] = self::sanitize( $schema[ $key ], $value );
			}
		}
		update_option( self::OPTION, $stored );
		self::$cache = null;
	}

	/**
	 * Forget the cache (after the option changed elsewhere).
	 *
	 * @return void
	 */
	public static function flush() {
		self::$cache = null;
	}
}
