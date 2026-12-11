<?php
defined( 'ABSPATH' ) || exit;

/**
 * Admin shell: menu, page registry, header/navigation, save handlers.
 *
 * Add-ons extend it with the `secureglut_pages` filter (register or replace a page) and the
 * `secureglut_page_{key}_form` actions (extra rows inside a free page's form).
 */
class SecureGlut_Admin {

	/**
	 * @return void
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'register_menus' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_filter( 'admin_body_class', array( __CLASS__, 'body_class' ) );
		add_filter( 'plugin_action_links_' . SECUREGLUT_BASENAME, array( __CLASS__, 'action_links' ) );

		self::action( 'secureglut_save', array( __CLASS__, 'handle_save' ) );
		self::action( 'secureglut_scan', array( __CLASS__, 'handle_scan' ) );
		self::action( 'secureglut_unlock', array( __CLASS__, 'handle_unlock' ) );
		self::action( 'secureglut_block', array( __CLASS__, 'handle_block' ) );
		self::action( 'secureglut_clear_log', array( __CLASS__, 'handle_clear_log' ) );
	}

	/** @return string Capability needed for every screen. */
	public static function cap() {
		return apply_filters( 'secureglut_capability', 'manage_options' );
	}

	/**
	 * Register an admin-post action that checks the nonce and capability first.
	 *
	 * @param string   $name     Action name (also the nonce action).
	 * @param callable $callback Handler.
	 * @return void
	 */
	public static function action( $name, $callback ) {
		add_action(
			'admin_post_' . $name,
			static function () use ( $name, $callback ) {
				if ( ! current_user_can( self::cap() ) ) {
					wp_die( esc_html__( 'You are not allowed to do this.', 'secureglut' ), 403 );
				}
				check_admin_referer( $name );
				call_user_func( $callback );
			}
		);
	}

	/* ── Page registry ────────────────────────────────────────────────────── */

	/**
	 * Groups shown in the header navigation.
	 *
	 * @return array key => label
	 */
	public static function groups() {
		return array(
			'overview'   => __( 'Dashboard', 'secureglut' ),
			'access'     => __( 'Login & Access', 'secureglut' ),
			'protection' => __( 'Site Protection', 'secureglut' ),
			'monitoring' => __( 'Monitoring', 'secureglut' ),
			'settings'   => __( 'Settings', 'secureglut' ),
		);
	}

	/**
	 * Every page. Key => title, group, icon, desc, render, pro.
	 *
	 * @return array
	 */
	public static function pages() {
		$pages = array(
			'dashboard' => array( 'title' => __( 'Dashboard', 'secureglut' ), 'group' => 'overview', 'icon' => 'grid', 'desc' => __( 'Your security score, recent activity and what to fix next.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'dashboard' ) ),
			'hardening' => array( 'title' => __( 'Hardening', 'secureglut' ), 'group' => 'protection', 'icon' => 'shield', 'desc' => __( 'Close common WordPress weak spots with one switch each.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'hardening' ) ),
			'login'     => array( 'title' => __( 'Login Protection', 'secureglut' ), 'group' => 'access', 'icon' => 'lock', 'desc' => __( 'Stop brute-force attacks with attempt limits and progressive lockouts.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'login' ) ),
			'firewall'  => array( 'title' => __( 'Firewall', 'secureglut' ), 'group' => 'protection', 'icon' => 'flame', 'desc' => __( 'Block malicious requests before WordPress loads.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'firewall' ) ),
			'headers'   => array( 'title' => __( 'Security Headers', 'secureglut' ), 'group' => 'protection', 'icon' => 'file', 'desc' => __( 'Tell browsers how to protect your visitors.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'headers' ) ),
			'activity'  => array( 'title' => __( 'Activity Log', 'secureglut' ), 'group' => 'monitoring', 'icon' => 'list', 'desc' => __( 'Who did what, and which attacks were stopped.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'activity' ) ),
			'integrity' => array( 'title' => __( 'File Integrity', 'secureglut' ), 'group' => 'monitoring', 'icon' => 'search', 'desc' => __( 'Compare WordPress core files with the official checksums.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'integrity' ) ),
			'settings'  => array( 'title' => __( 'Settings', 'secureglut' ), 'group' => 'settings', 'icon' => 'sliders', 'desc' => __( 'Alerts, IP detection, log retention and appearance.', 'secureglut' ), 'render' => array( 'SecureGlut_Pages', 'settings' ) ),
		);


		/**
		 * Register or replace screens.
		 *
		 * @param array $pages key => array( title, group, icon, desc, render, pro ).
		 */
		return apply_filters( 'secureglut_pages', $pages );
	}

	/**
	 * Menu / URL slug of a page key.
	 *
	 * @param string $key Page key.
	 * @return string
	 */
	public static function slug( $key ) {
		return 'dashboard' === $key ? 'secureglut' : 'secureglut-' . $key;
	}

	/**
	 * Admin URL of a page.
	 *
	 * @param string $key  Page key.
	 * @param array  $args Extra query args.
	 * @return string
	 */
	public static function url( $key, array $args = array() ) {
		return add_query_arg( $args, admin_url( 'admin.php?page=' . self::slug( $key ) ) );
	}

	/**
	 * Page key of the current request ('' when not ours).
	 *
	 * @return string
	 */
	public static function current_key() {
		$slug = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		if ( 'secureglut' === $slug ) {
			return 'dashboard';
		}
		if ( 0 === strpos( $slug, 'secureglut-' ) ) {
			$key = substr( $slug, 13 );
			return isset( self::pages()[ $key ] ) ? $key : '';
		}
		return '';
	}

	/* ── WordPress menu & assets ──────────────────────────────────────────── */

	/** Register the WordPress admin menu. */
	public static function register_menus() {
		$icon = 'data:image/svg+xml;base64,' . base64_encode( '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#a7aaad" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions
		add_menu_page( 'SecureGlut', 'SecureGlut', self::cap(), 'secureglut', array( __CLASS__, 'render' ), $icon, 80 );
		foreach ( self::pages() as $key => $page ) {
			if ( ! empty( $page['hidden'] ) || ! empty( $page['no_menu'] ) ) {
				continue;
			}
			$title = $page['title'];
			add_submenu_page( 'secureglut', $page['title'], $title, self::cap(), self::slug( $key ), array( __CLASS__, 'render' ) );
		}
	}

	/**
	 * Body class that turns the screen into the full-page app.
	 *
	 * @param string $classes Classes.
	 * @return string
	 */
	public static function body_class( $classes ) {
		return self::current_key() ? $classes . ' secureglut-admin-page' : $classes;
	}

	/** Load the stylesheet and script on our screens only. */
	public static function enqueue() {
		if ( ! self::current_key() ) {
			return;
		}
		wp_enqueue_style( 'secureglut-admin', SECUREGLUT_URL . 'assets/admin.css', array(), SECUREGLUT_VERSION . '.' . filemtime( SECUREGLUT_DIR . 'assets/admin.css' ) );
		wp_enqueue_script( 'secureglut-admin', SECUREGLUT_URL . 'assets/admin.js', array(), SECUREGLUT_VERSION . '.' . filemtime( SECUREGLUT_DIR . 'assets/admin.js' ), true );
		$accent = sanitize_hex_color( (string) SecureGlut_Settings::get( 'admin_accent' ) );
		if ( $accent ) {
			wp_add_inline_style( 'secureglut-admin', ':root{--sg-accent:' . $accent . ';}' );
		}
		do_action( 'secureglut_admin_enqueue', self::current_key() );
	}

	/**
	 * Plugins screen links.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public static function action_links( $links ) {
		$extra = array( '<a href="' . esc_url( self::url( 'dashboard' ) ) . '">' . esc_html__( 'Dashboard', 'secureglut' ) . '</a>' );
		return array_merge( $extra, $links );
	}

	/* ── Flash messages ───────────────────────────────────────────────────── */

	/**
	 * Show a message on the next screen.
	 *
	 * @param string $message Text.
	 * @param string $type    ok | warn | bad | info.
	 * @return void
	 */
	public static function flash( $message, $type = 'ok' ) {
		$all   = get_transient( 'secureglut_flash_' . get_current_user_id() );
		$all   = is_array( $all ) ? $all : array();
		$all[] = array( $message, $type );
		set_transient( 'secureglut_flash_' . get_current_user_id(), $all, 60 );
	}

	/** @return array Pending messages (cleared). */
	private static function take_flash() {
		$key = 'secureglut_flash_' . get_current_user_id();
		$all = get_transient( $key );
		delete_transient( $key );
		return is_array( $all ) ? $all : array();
	}

	/**
	 * Redirect to a screen and stop.
	 *
	 * @param string $key  Page key.
	 * @param array  $args Query args.
	 * @return void
	 */
	public static function back( $key, array $args = array() ) {
		wp_safe_redirect( self::url( $key, $args ) );
		exit;
	}

	/* ── Rendering ────────────────────────────────────────────────────────── */

	/** Render the current screen inside the app shell. */
	public static function render() {
		$key   = self::current_key();
		$pages = self::pages();
		if ( ! $key || ! current_user_can( self::cap() ) ) {
			wp_die( esc_html__( 'Unauthorized access.', 'secureglut' ) );
		}
		$page   = $pages[ $key ];
		$group  = $page['group'];

		// Group => first visible page.
		$nav = array();
		foreach ( self::groups() as $g => $label ) {
			foreach ( $pages as $k => $p ) {
				if ( $p['group'] === $g && empty( $p['hidden'] ) ) {
					$nav[ $g ] = $k;
					break;
				}
			}
		}
		$tabs = array();
		foreach ( $pages as $k => $p ) {
			if ( $p['group'] === $group && empty( $p['hidden'] ) ) {
				$tabs[ $k ] = $p;
			}
		}

		echo '<div id="secureglut-app" class="sg-app">';
		echo '<header class="sg-header"><div class="sg-header-left">';
		echo '<button type="button" class="sg-hamburger" aria-label="' . esc_attr__( 'Open menu', 'secureglut' ) . '" aria-expanded="false" data-sg-drawer="open"><span></span><span></span><span></span></button>';
		echo wp_kses( '<a class="sg-header-back" href="' . esc_url( admin_url() ) . '" title="' . esc_attr__( 'Back to WordPress Admin', 'secureglut' ) . '">' . SecureGlut_UI::icon( 'back', 16 ) . SecureGlut_UI::icon( 'home', 16 ) . '</a>', SecureGlut_UI::allowed_html() );
		echo wp_kses( '<a class="sg-logo" href="' . esc_url( self::url( 'dashboard' ) ) . '"><span class="sg-logo-mark">' . SecureGlut_UI::icon( 'shield', 20 ) . '</span><span class="sg-logo-text">Secure<b>Glut</b></span>', SecureGlut_UI::allowed_html() );
		echo '</a></div><nav class="sg-header-nav">';
		foreach ( $nav as $g => $k ) {
			printf( '<a href="%s" class="%s">%s</a>', esc_url( self::url( $k ) ), $g === $group ? 'active' : '', esc_html( self::groups()[ $g ] ) );
		}
		echo '</nav><div class="sg-header-right"><span class="sg-version">v' . esc_html( SECUREGLUT_VERSION ) . '</span></div></header>';

		self::render_drawer( $pages, $key );

		echo '<main class="sg-content">';
		foreach ( self::take_flash() as $f ) {
			SecureGlut_UI::notice( $f[0], $f[1] );
		}

		if ( count( $tabs ) > 1 ) {
			echo '<div class="sg-tabs">';
			foreach ( $tabs as $k => $p ) {
				printf(
					'<a href="%s" class="sg-tab %s">%s%s%s</a>',
					esc_url( self::url( $k ) ),
					$k === $key ? 'active' : '',
					wp_kses( SecureGlut_UI::icon( $p['icon'], 15 ), SecureGlut_UI::allowed_html() ),
					esc_html( $p['title'] ),
					''
				);
			}
			echo '</div>';
		}

		echo '<div class="sg-page-header"><div><h1 class="sg-page-title">' . esc_html( $page['title'] ) . '</h1><p class="sg-page-subtitle">' . esc_html( $page['desc'] ) . '</p></div></div>';

		call_user_func( $page['render'], $key );
		echo '</main></div>';
	}

	/**
	 * Slide-out menu (opened by the hamburger button, like the FormGlut side menu).
	 *
	 * @param array  $pages Pages.
	 * @param string $key   Current page key.
	 * @return void
	 */
	private static function render_drawer( array $pages, $key ) {
		$labels           = self::groups();
		echo '<div class="sg-overlay" data-sg-drawer="close"></div><aside class="sg-drawer" aria-hidden="true" aria-label="' . esc_attr__( 'SecureGlut menu', 'secureglut' ) . '">';
		echo wp_kses( '<div class="sg-drawer-head"><span class="sg-logo-mark">' . SecureGlut_UI::icon( 'shield', 20 ) . '</span><span class="sg-logo-text">Secure<b>Glut</b></span><button type="button" class="sg-drawer-close" aria-label="' . esc_attr__( 'Close menu', 'secureglut' ) . '" data-sg-drawer="close">' . SecureGlut_UI::icon( 'x', 18 ) . '</button></div>', SecureGlut_UI::allowed_html() );
		echo '<nav class="sg-drawer-nav">';
		foreach ( $labels as $g => $label ) {
			$items = array();
			foreach ( $pages as $k => $p ) {
				if ( $p['group'] === $g && empty( $p['hidden'] ) ) {
					$items[ $k ] = $p;
				}
			}
			if ( ! $items ) {
				continue;
			}
			echo '<div class="sg-drawer-group">' . esc_html( $label ) . '</div>';
			foreach ( $items as $k => $p ) {
				printf(
					'<a href="%s" class="%s"><span class="ic">%s</span><span class="tx">%s</span>%s</a>',
					esc_url( self::url( $k ) ),
					$k === $key ? 'active' : '',
					wp_kses( SecureGlut_UI::icon( $p['icon'], 16 ), SecureGlut_UI::allowed_html() ),
					esc_html( $p['title'] ),
					''
				);
			}
		}
		echo wp_kses( '</nav><div class="sg-drawer-foot"><a href="' . esc_url( admin_url() ) . '"><span class="ic">' . SecureGlut_UI::icon( 'home', 16 ) . '</span><span class="tx">' . esc_html__( 'WordPress Dashboard', 'secureglut' ) . '</span></a></div></aside>', SecureGlut_UI::allowed_html() );
	}

	/* ── Handlers ─────────────────────────────────────────────────────────── */

	/** Save the settings of one form. */
	public static function handle_save() {
		$page   = isset( $_POST['secureglut_page'] ) ? sanitize_key( wp_unslash( $_POST['secureglut_page'] ) ) : 'dashboard'; // phpcs:ignore WordPress.Security.NonceVerification
		$keys   = isset( $_POST['secureglut_keys'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['secureglut_keys'] ) ) : array(); // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
		$input  = isset( $_POST['secureglut_opt'] ) ? (array) wp_unslash( $_POST['secureglut_opt'] ) : array(); // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
		$schema = SecureGlut_Settings::schema();
		$before = SecureGlut_Settings::all();
		$values = array();

		foreach ( array_unique( $keys ) as $key ) {
			if ( ! isset( $schema[ $key ] ) ) {
				continue;
			}
			if ( array_key_exists( $key, $input ) ) {
				if ( is_array( $input[ $key ] ) ) {
					$values[ $key ] = 'list' === $schema[ $key ]['type'] ? implode( "\n", array_map( 'sanitize_text_field', $input[ $key ] ) ) : '';
				} else {
					$values[ $key ] = $input[ $key ];
				}
			} elseif ( 'bool' === $schema[ $key ]['type'] ) {
				$values[ $key ] = false;
			}
		}

		// Never let an admin lock themselves out through the block list.
		if ( isset( $values['fw_blocklist'] ) ) {
			$clean = SecureGlut_Settings::sanitize( $schema['fw_blocklist'], $values['fw_blocklist'] );
			$mine  = SecureGlut_Utils::ip();
			if ( SecureGlut_Utils::ip_in_list( $mine, preg_split( '/\R/', $clean ) ) ) {
				unset( $values['fw_blocklist'] );
				/* translators: %s: IP address */
				self::flash( sprintf( __( 'The block list was not saved because it contains your own IP address (%s).', 'secureglut' ), esc_html( $mine ) ), 'bad' );
			}
		}

		/**
		 * Last chance to change or veto values before they are stored.
		 *
		 * @param array  $values Key => raw value.
		 * @param string $page   Page key.
		 */
		$values = apply_filters( 'secureglut_before_save', $values, $page );
		SecureGlut_Settings::update( $values );

		$changed = array();
		foreach ( SecureGlut_Settings::all() as $k => $v ) {
			if ( isset( $before[ $k ] ) && $before[ $k ] !== $v && array_key_exists( $k, $values ) ) {
				$changed[] = $k;
			}
		}
		if ( $changed ) {
			/* translators: %s: setting names */
			SecureGlut_Log::add( 'settings', sprintf( __( 'Settings changed: %s', 'secureglut' ), implode( ', ', $changed ) ), 'notice' );
		}

		$htaccess_ok = true;
		foreach ( $values as $k => $unused ) {
			if ( 0 === strpos( $k, 'hd_' ) ) {
				$htaccess_ok = SecureGlut_Hardening::sync_htaccess();
				break;
			}
		}
		do_action( 'secureglut_settings_saved', array_keys( $values ), $page );

		if ( ! $htaccess_ok && SecureGlut_Utils::is_apache() ) {
			self::flash( __( 'Settings saved, but the .htaccess file is not writable, so the server rules were not updated.', 'secureglut' ), 'warn' );
		} else {
			self::flash( __( 'Settings saved.', 'secureglut' ), 'ok' );
		}
		self::back( isset( self::pages()[ $page ] ) ? $page : 'dashboard' );
	}

	/** Run the core integrity scan. */
	public static function handle_scan() {
		$r = SecureGlut_Integrity::scan();
		if ( $r['error'] ) {
			self::flash( $r['error'], 'bad' );
		} elseif ( SecureGlut_Integrity::problems( $r ) ) {
			self::flash( __( 'Scan finished: some files need attention.', 'secureglut' ), 'warn' );
		} else {
			self::flash( __( 'Scan finished: all core files match the official checksums.', 'secureglut' ), 'ok' );
		}
		self::back( 'integrity' );
	}

	/** Remove a lockout. */
	public static function handle_unlock() {
		$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			SecureGlut_Login::unlock( $ip );
			/* translators: %s: IP */
			self::flash( sprintf( __( '%s was unlocked.', 'secureglut' ), esc_html( $ip ) ) );
		}
		self::back( 'login' );
	}

	/** Add an IP to the firewall block list. */
	public static function handle_block() {
		$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		if ( filter_var( $ip, FILTER_VALIDATE_IP ) && SecureGlut_Utils::ip() !== $ip ) {
			SecureGlut_Firewall::block_ip( $ip );
			SecureGlut_Login::unlock( $ip );
			/* translators: %s: IP */
			self::flash( sprintf( __( '%s was added to the firewall block list.', 'secureglut' ), esc_html( $ip ) ) );
		}
		self::back( 'login' );
	}

	/** Empty the activity log. */
	public static function handle_clear_log() {
		SecureGlut_Log::clear();
		self::flash( __( 'Activity log cleared.', 'secureglut' ) );
		self::back( 'activity' );
	}
}
