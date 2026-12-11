<?php
defined( 'ABSPATH' ) || exit;

/**
 * Small helpers: client IP, IP list matching, formatting.
 */
class SecureGlut_Utils {

	/**
	 * The visitor's IP address, using the header chosen in Settings.
	 *
	 * @return string
	 */
	public static function ip() {
		static $ip = null;
		if ( null !== $ip ) {
			return $ip;
		}
		$header = SecureGlut_Settings::get( 'ip_header' );
		$allowed = array( 'REMOTE_ADDR', 'HTTP_X_FORWARDED_FOR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP' );
		if ( ! in_array( $header, $allowed, true ) ) {
			$header = 'REMOTE_ADDR';
		}
		$raw = isset( $_SERVER[ $header ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) : '';
		if ( 'HTTP_X_FORWARDED_FOR' === $header && false !== strpos( $raw, ',' ) ) {
			$raw = trim( explode( ',', $raw )[0] );
		}
		if ( ! filter_var( $raw, FILTER_VALIDATE_IP ) ) {
			$raw = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		}
		$ip = filter_var( $raw, FILTER_VALIDATE_IP ) ? $raw : '0.0.0.0';
		return $ip;
	}

	/**
	 * Does $ip match any entry (single IP or CIDR) of $list?
	 *
	 * @param string   $ip   IP address.
	 * @param string[] $list Entries.
	 * @return bool
	 */
	public static function ip_in_list( $ip, array $list ) {
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $bin ) {
			return false;
		}
		foreach ( $list as $entry ) {
			$entry = trim( $entry );
			if ( '' === $entry ) {
				continue;
			}
			if ( false === strpos( $entry, '/' ) ) {
				if ( $entry === $ip ) {
					return true;
				}
				$eb = @inet_pton( $entry ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				if ( false !== $eb && $eb === $bin ) {
					return true;
				}
				continue;
			}
			list( $subnet, $bits ) = explode( '/', $entry, 2 );
			$sb = @inet_pton( $subnet ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( false === $sb || strlen( $sb ) !== strlen( $bin ) || ! ctype_digit( $bits ) ) {
				continue;
			}
			$bits = (int) $bits;
			if ( $bits > strlen( $bin ) * 8 ) {
				continue;
			}
			$bytes = intdiv( $bits, 8 );
			if ( substr( $bin, 0, $bytes ) !== substr( $sb, 0, $bytes ) ) {
				continue;
			}
			$rest = $bits % 8;
			if ( 0 === $rest ) {
				return true;
			}
			$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
			if ( ( ord( $bin[ $bytes ] ) & $mask ) === ( ord( $sb[ $bytes ] ) & $mask ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Is this entry a valid IP or CIDR?
	 *
	 * @param string $entry Entry.
	 * @return bool
	 */
	public static function valid_ip_entry( $entry ) {
		if ( false === strpos( $entry, '/' ) ) {
			return (bool) filter_var( $entry, FILTER_VALIDATE_IP );
		}
		list( $ip, $bits ) = explode( '/', $entry, 2 );
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || ! ctype_digit( $bits ) ) {
			return false;
		}
		return (int) $bits <= ( false !== strpos( $ip, ':' ) ? 128 : 32 );
	}

	/**
	 * "5 minutes ago" style time from a MySQL GMT date.
	 *
	 * @param string $gmt Date (UTC).
	 * @return string
	 */
	public static function ago( $gmt ) {
		$ts = strtotime( $gmt . ' UTC' );
		if ( ! $ts ) {
			return '';
		}
		/* translators: %s: human time difference */
		return sprintf( __( '%s ago', 'secureglut' ), human_time_diff( $ts, time() ) );
	}

	/**
	 * The user is on an Apache-compatible server (.htaccess works).
	 *
	 * @return bool
	 */
	public static function is_apache() {
		$sw = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '';
		return false !== stripos( $sw, 'apache' ) || false !== stripos( $sw, 'litespeed' );
	}
}
