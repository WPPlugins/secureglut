<?php
defined( 'ABSPATH' ) || exit;

/**
 * WordPress core file integrity: compares core files with the official checksums.
 */
class SecureGlut_Integrity {

	const OPTION = 'secureglut_integrity';

	/**
	 * @return void
	 */
	public static function init() {
		// Hook for add-ons (SecureGlut Pro schedules scans through the daily cron).
	}

	/**
	 * Last stored result.
	 *
	 * @return array|null time, version, checked, modified[], missing[], unknown[], error
	 */
	public static function last() {
		$data = get_option( self::OPTION );
		return is_array( $data ) ? $data : null;
	}

	/**
	 * Run a scan and store the result.
	 *
	 * @return array
	 */
	public static function scan() {
		global $wp_version, $wp_local_package;
		require_once ABSPATH . 'wp-admin/includes/update.php';
		require_once ABSPATH . 'wp-admin/includes/file.php';
		@set_time_limit( 120 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, Squiz.PHP.DiscouragedFunctions

		$locale    = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		$checksums = get_core_checksums( $wp_version, $locale );
		$result    = array(
			'time'     => time(),
			'version'  => $wp_version,
			'checked'  => 0,
			'modified' => array(),
			'missing'  => array(),
			'unknown'  => array(),
			'error'    => '',
		);
		if ( ! is_array( $checksums ) ) {
			$result['error'] = __( 'The official checksums could not be downloaded from api.wordpress.org. Try again later.', 'secureglut' );
			update_option( self::OPTION, $result, false );
			return $result;
		}

		foreach ( $checksums as $file => $md5 ) {
			if ( 0 === strpos( $file, 'wp-content/' ) ) {
				continue;
			}
			$path = ABSPATH . $file;
			if ( ! file_exists( $path ) ) {
				$result['missing'][] = $file;
				continue;
			}
			++$result['checked'];
			if ( md5_file( $path ) !== $md5 ) {
				$result['modified'][] = $file;
			}
		}

		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			if ( ! is_dir( ABSPATH . $dir ) ) {
				continue;
			}
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH . $dir, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $item ) {
				if ( ! $item->isFile() ) {
					continue;
				}
				$rel = str_replace( '\\', '/', substr( $item->getPathname(), strlen( ABSPATH ) ) );
				if ( ! isset( $checksums[ $rel ] ) && preg_match( '/\.(php|phtml|phar|js|html?)$/i', $rel ) ) {
					$result['unknown'][] = $rel;
				}
			}
		}
		foreach ( (array) scandir( ABSPATH ) as $name ) {
			if ( preg_match( '/\.php$/i', $name ) && is_file( ABSPATH . $name ) && ! isset( $checksums[ $name ] ) && 'wp-config.php' !== $name ) {
				$result['unknown'][] = $name;
			}
		}

		foreach ( array( 'modified', 'missing', 'unknown' ) as $key ) {
			sort( $result[ $key ] );
			$result[ $key ] = array_slice( $result[ $key ], 0, 500 );
		}
		update_option( self::OPTION, $result, false );

		$bad = count( $result['modified'] ) + count( $result['missing'] ) + count( $result['unknown'] );
		SecureGlut_Log::add(
			'integrity_scan',
			/* translators: 1: files checked 2: problems */
			sprintf( __( 'Core integrity scan: %1$d files checked, %2$d problems.', 'secureglut' ), $result['checked'], $bad ),
			$bad ? 'critical' : 'info'
		);
		do_action( 'secureglut_integrity_scanned', $result );
		return $result;
	}

	/**
	 * Number of problems in a result.
	 *
	 * @param array|null $r Result.
	 * @return int
	 */
	public static function problems( $r ) {
		return $r ? count( $r['modified'] ) + count( $r['missing'] ) + count( $r['unknown'] ) : 0;
	}
}
