<?php
defined( 'ABSPATH' ) || exit;

/**
 * HTTP security headers for the front end, login page and admin.
 */
class SecureGlut_Headers {

	/**
	 * @return void
	 */
	public static function init() {
		add_action( 'send_headers', array( __CLASS__, 'send' ) );
		add_action( 'login_init', array( __CLASS__, 'send' ) );
		add_action( 'admin_init', array( __CLASS__, 'send' ) );
	}

	/**
	 * Headers to send, name => value. Add-ons extend this with the `secureglut_headers` filter.
	 *
	 * @return array
	 */
	public static function headers() {
		$s       = SecureGlut_Settings::all();
		$headers = array();
		if ( $s['hdr_frame'] ) {
			$headers['X-Frame-Options'] = $s['hdr_frame'];
		}
		if ( $s['hdr_nosniff'] ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}
		if ( $s['hdr_referrer'] ) {
			$headers['Referrer-Policy'] = $s['hdr_referrer'];
		}
		if ( $s['hdr_xss'] ) {
			$headers['X-XSS-Protection'] = '1; mode=block';
		}
		/**
		 * @param array $headers Header name => value.
		 * @param array $s       Settings.
		 */
		return apply_filters( 'secureglut_headers', $headers, $s );
	}

	/** Send the headers once. */
	public static function send() {
		static $done = false;
		if ( $done || headers_sent() ) {
			return;
		}
		$done = true;
		foreach ( self::headers() as $name => $value ) {
			header( $name . ': ' . str_replace( array( "\r", "\n" ), '', $value ) );
		}
		if ( SecureGlut_Settings::get( 'hdr_hide_powered' ) ) {
			header_remove( 'X-Powered-By' );
		}
	}
}
