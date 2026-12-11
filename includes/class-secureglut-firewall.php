<?php
defined( 'ABSPATH' ) || exit;

/**
 * Request firewall: IP block/allow lists, bad query strings, bad user agents, risky methods.
 * Runs on plugins_loaded, before WordPress builds the request.
 */
class SecureGlut_Firewall {

	/**
	 * @return void
	 */
	public static function init() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) || ! SecureGlut_Settings::get( 'fw_enabled' ) ) {
			return;
		}
		self::inspect();
	}

	/**
	 * Regex patterns that must never appear in a URL (matched against the URL-decoded request URI).
	 *
	 * @return string[]
	 */
	public static function bad_patterns() {
		return apply_filters(
			'secureglut_firewall_patterns',
			array(
				'/\bunion\b[\s\S]{0,40}\bselect\b/i',
				'/\bselect\b[\s\S]{1,80}\bfrom\b[\s\S]{1,40}\b(information_schema|wp_users|users)\b/i',
				'/information_schema/i',
				'/\b(drop|truncate)\s+table\b/i',
				'/\bconcat\s*\(/i',
				'/\b(sleep|benchmark)\s*\(\s*\d/i',
				'/(\.\.\/|\.\.\\\\){2,}/',
				'/etc\/(passwd|shadow)/i',
				'/\/proc\/self\/environ/i',
				'/\bbase64_(en|de)code\s*\(/i',
				'/\beval\s*\(/i',
				'/<\s*script/i',
				'/\bphp:\/\/(input|filter)/i',
				'/\b(wp-config\.php|\.env)\b.*(\?|=)/i',
			)
		);
	}

	/**
	 * Check the request and stop it when it breaks a rule.
	 *
	 * @return void
	 */
	private static function inspect() {
		$ip = SecureGlut_Utils::ip();
		if ( SecureGlut_Utils::ip_in_list( $ip, SecureGlut_Settings::get_list( 'fw_allowlist' ) ) ) {
			return;
		}

		/**
		 * Return a reason string to block, or null to let the request through. Add-ons add rules here.
		 *
		 * @param string|null $reason Reason.
		 * @param string      $ip     Client IP.
		 */
		$reason = apply_filters( 'secureglut_firewall_pre', null, $ip );

		if ( null === $reason && SecureGlut_Utils::ip_in_list( $ip, SecureGlut_Settings::get_list( 'fw_blocklist' ) ) ) {
			$reason = __( 'IP is on the block list', 'secureglut' );
		}

		$uri = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		if ( null === $reason && SecureGlut_Settings::get( 'fw_long_uri' ) && strlen( $uri ) > 2048 ) {
			$reason = __( 'Request URI too long', 'secureglut' );
		}

		if ( null === $reason && SecureGlut_Settings::get( 'fw_methods' ) ) {
			$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
			if ( in_array( $method, array( 'TRACE', 'TRACK', 'CONNECT' ), true ) ) {
				$reason = sprintf( /* translators: %s: HTTP method */ __( 'HTTP method %s is not allowed', 'secureglut' ), $method );
			}
		}

		if ( null === $reason && SecureGlut_Settings::get( 'fw_bad_agents' ) ) {
			$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ) : '';
			if ( '' !== $agent ) {
				foreach ( SecureGlut_Settings::get_list( 'fw_agent_list' ) as $needle ) {
					if ( false !== strpos( $agent, strtolower( $needle ) ) ) {
						$reason = sprintf( /* translators: %s: user agent keyword */ __( 'Blocked user agent (%s)', 'secureglut' ), $needle );
						break;
					}
				}
			}
		}

		if ( null === $reason && SecureGlut_Settings::get( 'fw_bad_queries' ) && ( false !== strpos( $uri, '?' ) || false !== strpos( $uri, '%' ) || false !== strpos( $uri, '..' ) ) ) {
			$decoded = rawurldecode( rawurldecode( $uri ) );
			foreach ( self::bad_patterns() as $pattern ) {
				if ( preg_match( $pattern, $decoded ) ) {
					$reason = __( 'Malicious pattern in the URL', 'secureglut' );
					break;
				}
			}
		}

		if ( null !== $reason ) {
			self::block( $ip, $reason );
		}
	}

	/**
	 * Log (at most once a minute per IP and reason) and send a 403.
	 *
	 * @param string $ip     IP.
	 * @param string $reason Reason.
	 * @return void
	 */
	private static function block( $ip, $reason ) {
		$key = 'secureglut_fwlog_' . md5( $ip . $reason );
		if ( ! get_transient( $key ) ) {
			set_transient( $key, 1, MINUTE_IN_SECONDS );
			$uri = isset( $_SERVER['REQUEST_URI'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), 0, 200 ) : '';
			/* translators: 1: reason 2: IP 3: URL */
			SecureGlut_Log::add( 'firewall_block', sprintf( __( '%1$s — %2$s requested %3$s', 'secureglut' ), $reason, $ip, $uri ), 'warning', array( 'user_id' => 0, 'ip' => $ip ) );
		}
		status_header( 403 );
		nocache_headers();
		wp_die(
			esc_html__( 'Access denied. Your request was blocked by the site firewall.', 'secureglut' ),
			esc_html__( 'Blocked', 'secureglut' ),
			array( 'response' => 403 )
		);
	}

	/**
	 * Add an IP to the block list.
	 *
	 * @param string $ip IP or CIDR.
	 * @return void
	 */
	public static function block_ip( $ip ) {
		if ( ! SecureGlut_Utils::valid_ip_entry( $ip ) ) {
			return;
		}
		$list   = SecureGlut_Settings::get_list( 'fw_blocklist' );
		$list[] = $ip;
		SecureGlut_Settings::update( array( 'fw_blocklist' => implode( "\n", array_unique( $list ) ) ) );
	}
}
