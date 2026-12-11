<?php
defined( 'ABSPATH' ) || exit;

/**
 * Database tables, activation and the daily cron.
 */
class SecureGlut_DB {

	const DB_VERSION = '1';

	/**
	 * Table names.
	 *
	 * @param string $which logs | lockouts.
	 * @return string
	 */
	public static function table( $which ) {
		global $wpdb;
		return $wpdb->prefix . 'secureglut_' . $which;
	}

	/**
	 * Activation: tables and cron.
	 *
	 * @return void
	 */
	public static function activate() {
		self::create_tables();
		if ( ! wp_next_scheduled( 'secureglut_daily' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'secureglut_daily' );
		}
	}

	/**
	 * Deactivation: stop cron and remove our .htaccess rules.
	 *
	 * @return void
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( 'secureglut_daily' );
		SecureGlut_Hardening::remove_htaccess();
	}

	/**
	 * Create the tables again when the schema version changed.
	 *
	 * @return void
	 */
	public static function maybe_upgrade() {
		if ( get_option( 'secureglut_db_version' ) !== self::DB_VERSION ) {
			self::create_tables();
		}
		if ( ! wp_next_scheduled( 'secureglut_daily' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'secureglut_daily' );
		}
	}

	/**
	 * Create tables.
	 *
	 * @return void
	 */
	public static function create_tables() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$logs    = self::table( 'logs' );
		$locks   = self::table( 'lockouts' );

		dbDelta(
			"CREATE TABLE {$logs} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				created_gmt datetime NOT NULL,
				level varchar(10) NOT NULL DEFAULT 'info',
				event varchar(40) NOT NULL DEFAULT '',
				user_id bigint(20) unsigned NOT NULL DEFAULT 0,
				username varchar(60) NOT NULL DEFAULT '',
				ip varchar(45) NOT NULL DEFAULT '',
				message text NOT NULL,
				PRIMARY KEY  (id),
				KEY created_gmt (created_gmt),
				KEY event (event),
				KEY level (level)
			) {$charset};"
		);
		dbDelta(
			"CREATE TABLE {$locks} (
				ip varchar(45) NOT NULL,
				attempts int(11) NOT NULL DEFAULT 0,
				strikes int(11) NOT NULL DEFAULT 0,
				locked_until bigint(20) unsigned NOT NULL DEFAULT 0,
				last_attempt bigint(20) unsigned NOT NULL DEFAULT 0,
				last_username varchar(60) NOT NULL DEFAULT '',
				PRIMARY KEY  (ip),
				KEY locked_until (locked_until)
			) {$charset};"
		);
		update_option( 'secureglut_db_version', self::DB_VERSION );
	}
}
