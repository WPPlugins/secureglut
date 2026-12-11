<?php
defined( 'ABSPATH' ) || exit;

/**
 * Login protection: attempt limiting with progressive lockouts and a honeypot field.
 */
class SecureGlut_Login {

	const HONEYPOT = 'secureglut_website';

	/**
	 * @return void
	 */
	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'gate' ), 100, 3 );
		add_action( 'wp_login_failed', array( __CLASS__, 'on_failed' ), 10, 2 );
		add_action( 'wp_login', array( __CLASS__, 'on_success' ), 10, 2 );
		add_action( 'login_form', array( __CLASS__, 'honeypot_field' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'honeypot_css' ) );
	}

	/**
	 * Reject the login when the IP is locked out or the honeypot was filled.
	 *
	 * @param WP_User|WP_Error|null $user     Result so far.
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null
	 */
	public static function gate( $user, $username, $password ) {
		if ( '' === (string) $username && '' === (string) $password ) {
			return $user; // Plain page view, nothing submitted.
		}
		if ( SecureGlut_Settings::get( 'login_honeypot' ) && ! empty( $_POST[ self::HONEYPOT ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification
			SecureGlut_Log::add( 'login_failed', __( 'Login blocked: honeypot field was filled.', 'secureglut' ), 'warning', array( 'username' => (string) $username ) );
			return new WP_Error( 'secureglut_bot', __( '<strong>Error:</strong> the login could not be completed.', 'secureglut' ) );
		}
		if ( SecureGlut_Settings::get( 'login_limit' ) ) {
			$wait = self::locked_for( SecureGlut_Utils::ip() );
			if ( $wait > 0 ) {
				return new WP_Error(
					'secureglut_locked',
					sprintf(
						/* translators: %s: minutes */
						__( '<strong>Error:</strong> too many failed attempts. Try again in %s.', 'secureglut' ),
						$wait >= 120 ? sprintf( /* translators: %d: minutes */ _n( '%d minute', '%d minutes', (int) ceil( $wait / 60 ), 'secureglut' ), (int) ceil( $wait / 60 ) ) : sprintf( /* translators: %d: seconds */ _n( '%d second', '%d seconds', $wait, 'secureglut' ), $wait )
					)
				);
			}
		}
		return $user;
	}

	/**
	 * Seconds left on this IP's lockout (0 when not locked).
	 *
	 * @param string $ip IP.
	 * @return int
	 */
	public static function locked_for( $ip ) {
		global $wpdb;
		if ( SecureGlut_Utils::ip_in_list( $ip, SecureGlut_Settings::get_list( 'fw_allowlist' ) ) ) {
			return 0;
		}
		$until = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT locked_until FROM %i WHERE ip = %s', SecureGlut_DB::table( 'lockouts' ), $ip ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
		return max( 0, $until - time() );
	}

	/**
	 * Count a failed attempt and lock the IP when the limit is reached.
	 *
	 * @param string        $username Username tried.
	 * @param WP_Error|null $error    Error.
	 * @return void
	 */
	public static function on_failed( $username, $error = null ) {
		global $wpdb;
		if ( $error instanceof WP_Error && 'secureglut_2fa_required' === $error->get_error_code() ) {
			return; // Correct password, the second factor was just not entered yet.
		}
		$ip = SecureGlut_Utils::ip();
		/* translators: 1: username 2: IP */
		SecureGlut_Log::add( 'login_failed', sprintf( __( 'Failed login for "%1$s" from %2$s.', 'secureglut' ), $username, $ip ), 'warning', array( 'username' => (string) $username, 'user_id' => 0 ) );

		if ( ! SecureGlut_Settings::get( 'login_limit' ) || SecureGlut_Utils::ip_in_list( $ip, SecureGlut_Settings::get_list( 'fw_allowlist' ) ) ) {
			return;
		}
		$table  = SecureGlut_DB::table( 'lockouts' );
		$now    = time();
		$window = (int) SecureGlut_Settings::get( 'login_window' ) * MINUTE_IN_SECONDS;
		$row    = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE ip = %s', $table, $ip ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter

		$attempts = 1;
		$strikes  = 0;
		if ( $row ) {
			$strikes  = (int) $row->strikes;
			$attempts = ( $now - (int) $row->last_attempt <= $window ) ? (int) $row->attempts + 1 : 1;
		}
		$locked_until = $row ? (int) $row->locked_until : 0;

		if ( $attempts >= (int) SecureGlut_Settings::get( 'login_max_attempts' ) ) {
			$minutes = (int) SecureGlut_Settings::get( 'login_lockout' );
			if ( SecureGlut_Settings::get( 'login_progressive' ) ) {
				$minutes *= (int) pow( 2, min( $strikes, 6 ) );
			}
			$minutes      = min( $minutes, 10080 );
			$locked_until = $now + $minutes * MINUTE_IN_SECONDS;
			++$strikes;
			$attempts = 0;
			/* translators: 1: IP 2: minutes */
			SecureGlut_Log::add( 'login_lockout', sprintf( __( 'IP %1$s locked out for %2$d minutes.', 'secureglut' ), $ip, $minutes ), 'critical', array( 'username' => (string) $username, 'user_id' => 0 ) );
			if ( SecureGlut_Settings::get( 'login_notify' ) ) {
				self::notify( $ip, $minutes, (string) $username );
			}
		}

		$wpdb->query( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
			$wpdb->prepare(
				'INSERT INTO %i (ip, attempts, strikes, locked_until, last_attempt, last_username) VALUES (%s, %d, %d, %d, %d, %s)
				ON DUPLICATE KEY UPDATE attempts = VALUES(attempts), strikes = VALUES(strikes), locked_until = VALUES(locked_until), last_attempt = VALUES(last_attempt), last_username = VALUES(last_username)',
				$table,
				$ip,
				$attempts,
				$strikes,
				$locked_until,
				$now,
				substr( sanitize_user( (string) $username, true ), 0, 60 )
			)
		);
	}

	/**
	 * A good login clears the attempt counter (keeps strikes).
	 *
	 * @param string  $login Username.
	 * @param WP_User $user  User.
	 * @return void
	 */
	public static function on_success( $login, $user ) {
		global $wpdb;
		$wpdb->update( SecureGlut_DB::table( 'lockouts' ), array( 'attempts' => 0 ), array( 'ip' => SecureGlut_Utils::ip() ) ); // phpcs:ignore WordPress.DB
	}

	/**
	 * Email the site owner about a lockout.
	 *
	 * @param string $ip       IP.
	 * @param int    $minutes  Lockout length.
	 * @param string $username Username.
	 * @return void
	 */
	private static function notify( $ip, $minutes, $username ) {
		$to = SecureGlut_Settings::get( 'alert_email' );
		$to = $to ? $to : get_option( 'admin_email' );
		wp_mail(
			$to,
			/* translators: %s: site name */
			sprintf( __( '[%s] Login lockout', 'secureglut' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
			/* translators: 1: IP 2: minutes 3: username */
			sprintf( __( "SecureGlut locked out %1\$s for %2\$d minutes after repeated failed logins.\nLast username tried: %3\$s", 'secureglut' ), $ip, $minutes, $username )
		);
	}

	/**
	 * Active lockouts for the admin table.
	 *
	 * @return object[]
	 */
	public static function active_lockouts() {
		global $wpdb;
		return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE locked_until > %d ORDER BY locked_until DESC LIMIT 100', SecureGlut_DB::table( 'lockouts' ), time() ) ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
	}

	/**
	 * Remove an IP's lockout.
	 *
	 * @param string $ip IP.
	 * @return void
	 */
	public static function unlock( $ip ) {
		global $wpdb;
		$wpdb->delete( SecureGlut_DB::table( 'lockouts' ), array( 'ip' => $ip ) ); // phpcs:ignore WordPress.DB
	}

	/** Hidden trap field. Humans never see it. */
	public static function honeypot_field() {
		if ( SecureGlut_Settings::get( 'login_honeypot' ) ) {
			echo '<p class="secureglut-hp" aria-hidden="true"><label>Website<input type="text" name="' . esc_attr( self::HONEYPOT ) . '" value="" tabindex="-1" autocomplete="off"></label></p>';
		}
	}

	/** Hide the trap field. */
	public static function honeypot_css() {
		wp_register_style( 'secureglut-login', false, array(), SECUREGLUT_VERSION );
		wp_enqueue_style( 'secureglut-login' );
		wp_add_inline_style( 'secureglut-login', '.secureglut-hp{position:absolute!important;left:-9999px!important;height:0;overflow:hidden}' );
	}
}
