<?php
defined( 'ABSPATH' ) || exit;

/**
 * Activity log: writes, queries and the WordPress events we record.
 */
class SecureGlut_Log {

	/**
	 * Hook the recorded events.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'secureglut_daily', array( __CLASS__, 'prune' ) );

		if ( ! SecureGlut_Settings::get( 'log_events' ) ) {
			return;
		}
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'on_user_register' ) );
		add_action( 'delete_user', array( __CLASS__, 'on_user_delete' ) );
		add_action( 'set_user_role', array( __CLASS__, 'on_role_change' ), 10, 3 );
		add_action( 'after_password_reset', array( __CLASS__, 'on_password_reset' ) );
		add_action( 'activated_plugin', array( __CLASS__, 'on_plugin_activated' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'on_plugin_deactivated' ) );
		add_action( 'deleted_plugin', array( __CLASS__, 'on_plugin_deleted' ) );
		add_action( 'switch_theme', array( __CLASS__, 'on_theme_switch' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'on_upgrade' ), 10, 2 );
		add_action( '_core_updated_successfully', array( __CLASS__, 'on_core_updated' ) );
	}

	/**
	 * Event slug => label.
	 *
	 * @return array
	 */
	public static function events() {
		return apply_filters(
			'secureglut_log_events',
			array(
				'login_success'      => __( 'Login', 'secureglut' ),
				'login_failed'       => __( 'Failed login', 'secureglut' ),
				'login_lockout'      => __( 'Lockout', 'secureglut' ),
				'firewall_block'     => __( 'Firewall block', 'secureglut' ),
				'user_created'       => __( 'User created', 'secureglut' ),
				'user_deleted'       => __( 'User deleted', 'secureglut' ),
				'user_role'          => __( 'Role changed', 'secureglut' ),
				'password_reset'     => __( 'Password reset', 'secureglut' ),
				'plugin'             => __( 'Plugin', 'secureglut' ),
				'theme'              => __( 'Theme', 'secureglut' ),
				'core_update'        => __( 'WordPress update', 'secureglut' ),
				'integrity_scan'     => __( 'Integrity scan', 'secureglut' ),
				'settings'           => __( 'Settings', 'secureglut' ),
			)
		);
	}

	/**
	 * Write one entry.
	 *
	 * @param string $event   Event slug.
	 * @param string $message Human message.
	 * @param string $level   info | notice | warning | critical.
	 * @param array  $args    Optional user_id, username, ip.
	 * @return void
	 */
	public static function add( $event, $message, $level = 'info', array $args = array() ) {
		global $wpdb;
		if ( ! SecureGlut_Settings::get( 'log_events' ) ) {
			return;
		}
		$user_id  = isset( $args['user_id'] ) ? (int) $args['user_id'] : get_current_user_id();
		$username = isset( $args['username'] ) ? $args['username'] : '';
		if ( '' === $username && $user_id ) {
			$user     = get_userdata( $user_id );
			$username = $user ? $user->user_login : '';
		}
		$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			SecureGlut_DB::table( 'logs' ),
			array(
				'created_gmt' => gmdate( 'Y-m-d H:i:s' ),
				'level'       => in_array( $level, array( 'info', 'notice', 'warning', 'critical' ), true ) ? $level : 'info',
				'event'       => substr( sanitize_key( $event ), 0, 40 ),
				'user_id'     => $user_id,
				'username'    => substr( sanitize_user( $username, true ), 0, 60 ),
				'ip'          => isset( $args['ip'] ) ? $args['ip'] : SecureGlut_Utils::ip(),
				'message'     => wp_strip_all_tags( $message ),
			)
		);
	}

	/**
	 * Query entries.
	 *
	 * @param array $args level, event, search, since (GMT datetime), per_page, page.
	 * @return array { items: object[], total: int }
	 */
	public static function query( array $args = array() ) {
		global $wpdb;
		$table = SecureGlut_DB::table( 'logs' );
		$where = array( '1=1' );
		$vals  = array();
		if ( ! empty( $args['level'] ) ) {
			$where[] = 'level = %s';
			$vals[]  = $args['level'];
		}
		if ( ! empty( $args['event'] ) ) {
			$where[] = 'event = %s';
			$vals[]  = $args['event'];
		}
		if ( ! empty( $args['since'] ) ) {
			$where[] = 'created_gmt >= %s';
			$vals[]  = $args['since'];
		}
		if ( ! empty( $args['search'] ) ) {
			$like    = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[] = '(message LIKE %s OR username LIKE %s OR ip LIKE %s)';
			array_push( $vals, $like, $like, $like );
		}
		$per_page = isset( $args['per_page'] ) ? max( 1, (int) $args['per_page'] ) : 25;
		$offset   = ( isset( $args['page'] ) ? max( 1, (int) $args['page'] ) - 1 : 0 ) * $per_page;
		$sql_where = implode( ' AND ', $where );

		// $sql_where only contains fixed column conditions with %s placeholders; values are bound below.
		$count_sql = 'SELECT COUNT(*) FROM %i WHERE ' . $sql_where;
		$rows_sql  = 'SELECT * FROM %i WHERE ' . $sql_where . ' ORDER BY id DESC LIMIT %d OFFSET %d';
		$total     = (int) $wpdb->get_var( $wpdb->prepare( $count_sql, array_merge( array( $table ), $vals ) ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$items     = $wpdb->get_results( $wpdb->prepare( $rows_sql, array_merge( array( $table ), $vals, array( $per_page, $offset ) ) ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter

		return array(
			'items' => $items ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Count entries of an event (or all) since a GMT datetime.
	 *
	 * @param string $since Datetime.
	 * @param string $event Event slug or ''.
	 * @return int
	 */
	public static function count_since( $since, $event = '' ) {
		global $wpdb;
		$table = SecureGlut_DB::table( 'logs' );
		if ( $event ) {
			return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE created_gmt >= %s AND event = %s', $table, $since, $event ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
		}
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE created_gmt >= %s', $table, $since ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
	}

	/**
	 * Delete entries older than the retention period.
	 *
	 * @return void
	 */
	public static function prune() {
		global $wpdb;
		$days  = max( 1, (int) SecureGlut_Settings::get( 'log_retention_days' ) );
		$table = SecureGlut_DB::table( 'logs' );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_gmt < %s', $table, gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE locked_until < %d AND last_attempt < %d', SecureGlut_DB::table( 'lockouts' ), time(), time() - DAY_IN_SECONDS ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
	}

	/**
	 * Remove every entry.
	 *
	 * @return void
	 */
	public static function clear() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', SecureGlut_DB::table( 'logs' ) ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
	}

	/* ── Event handlers ─────────────────────────────────────────────────── */

	/**
	 * @param string  $login Username.
	 * @param WP_User $user  User.
	 */
	public static function on_login( $login, $user ) {
		/* translators: %s: username */
		self::add( 'login_success', sprintf( __( '%s signed in.', 'secureglut' ), $login ), 'info', array( 'user_id' => $user->ID, 'username' => $login ) );
	}

	/** @param int $user_id User ID. */
	public static function on_user_register( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user ) {
			/* translators: 1: username 2: role */
			self::add( 'user_created', sprintf( __( 'User %1$s was created (role: %2$s).', 'secureglut' ), $user->user_login, implode( ', ', $user->roles ) ), in_array( 'administrator', $user->roles, true ) ? 'warning' : 'info' );
		}
	}

	/** @param int $user_id User ID. */
	public static function on_user_delete( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user ) {
			/* translators: %s: username */
			self::add( 'user_deleted', sprintf( __( 'User %s was deleted.', 'secureglut' ), $user->user_login ), 'warning' );
		}
	}

	/**
	 * @param int      $user_id   User ID.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Old roles.
	 */
	public static function on_role_change( $user_id, $role, $old_roles ) {
		$user = get_userdata( $user_id );
		if ( $user && $old_roles ) {
			/* translators: 1: username 2: old roles 3: new role */
			self::add( 'user_role', sprintf( __( 'Role of %1$s changed from %2$s to %3$s.', 'secureglut' ), $user->user_login, implode( ', ', $old_roles ), $role ), 'administrator' === $role ? 'warning' : 'notice' );
		}
	}

	/** @param WP_User $user User. */
	public static function on_password_reset( $user ) {
		/* translators: %s: username */
		self::add( 'password_reset', sprintf( __( 'Password of %s was reset.', 'secureglut' ), $user->user_login ), 'notice', array( 'user_id' => $user->ID, 'username' => $user->user_login ) );
	}

	/** @param string $plugin Plugin file. */
	public static function on_plugin_activated( $plugin ) {
		/* translators: %s: plugin file */
		self::add( 'plugin', sprintf( __( 'Plugin activated: %s', 'secureglut' ), $plugin ), 'notice' );
	}

	/** @param string $plugin Plugin file. */
	public static function on_plugin_deactivated( $plugin ) {
		/* translators: %s: plugin file */
		self::add( 'plugin', sprintf( __( 'Plugin deactivated: %s', 'secureglut' ), $plugin ), 'notice' );
	}

	/** @param string $plugin Plugin file. */
	public static function on_plugin_deleted( $plugin ) {
		/* translators: %s: plugin file */
		self::add( 'plugin', sprintf( __( 'Plugin deleted: %s', 'secureglut' ), $plugin ), 'warning' );
	}

	/**
	 * @param string   $new_name  Theme name.
	 * @param WP_Theme $new_theme Theme.
	 */
	public static function on_theme_switch( $new_name, $new_theme ) {
		/* translators: %s: theme name */
		self::add( 'theme', sprintf( __( 'Theme switched to %s.', 'secureglut' ), $new_name ), 'notice' );
	}

	/**
	 * @param WP_Upgrader $upgrader Upgrader.
	 * @param array       $options  Options.
	 */
	public static function on_upgrade( $upgrader, $options ) {
		if ( empty( $options['type'] ) || empty( $options['action'] ) || ! in_array( $options['type'], array( 'plugin', 'theme' ), true ) ) {
			return;
		}
		$items = array();
		if ( ! empty( $options['plugins'] ) ) {
			$items = (array) $options['plugins'];
		} elseif ( ! empty( $options['themes'] ) ) {
			$items = (array) $options['themes'];
		} elseif ( 'install' === $options['action'] ) {
			$info  = $upgrader->new_plugin_data ? $upgrader->new_plugin_data : array();
			$items = array( isset( $info['Name'] ) ? $info['Name'] : $options['type'] );
		}
		foreach ( $items as $item ) {
			/* translators: 1: type (plugin/theme) 2: action (install/update) 3: name */
			self::add( $options['type'], sprintf( __( '%1$s %2$s: %3$s', 'secureglut' ), ucfirst( $options['type'] ), 'install' === $options['action'] ? __( 'installed', 'secureglut' ) : __( 'updated', 'secureglut' ), $item ), 'notice' );
		}
	}

	/** @param string $version New version. */
	public static function on_core_updated( $version ) {
		/* translators: %s: version */
		self::add( 'core_update', sprintf( __( 'WordPress updated to %s.', 'secureglut' ), $version ), 'notice' );
	}
}
