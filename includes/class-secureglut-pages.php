<?php
defined( 'ABSPATH' ) || exit;

/**
 * The screens of the free plugin.
 */
class SecureGlut_Pages {

	/* ── Dashboard ────────────────────────────────────────────────────────── */

	/**
	 * Checklist behind the security score.
	 *
	 * @return array Each: label, pass, weight, page, hint.
	 */
	public static function checks() {
		$s       = SecureGlut_Settings::all();
		$core    = get_site_transient( 'update_core' );
		$latest  = true;
		if ( is_object( $core ) && ! empty( $core->updates ) && isset( $core->updates[0]->response ) && 'upgrade' === $core->updates[0]->response ) {
			$latest = false;
		}
		$integrity = SecureGlut_Integrity::last();
		$int_ok    = $integrity && ! $integrity['error'] && 0 === SecureGlut_Integrity::problems( $integrity ) && ( time() - $integrity['time'] ) < 30 * DAY_IN_SECONDS;

		$checks = array(
			array( 'label' => __( 'Login attempts are limited', 'secureglut' ), 'pass' => (bool) $s['login_limit'], 'weight' => 14, 'page' => 'login', 'hint' => __( 'Turn on Login Protection to stop brute-force attacks.', 'secureglut' ) ),
			array( 'label' => __( 'Firewall is active', 'secureglut' ), 'pass' => (bool) $s['fw_enabled'] && (bool) $s['fw_bad_queries'], 'weight' => 14, 'page' => 'firewall', 'hint' => __( 'Enable the firewall and malicious query blocking.', 'secureglut' ) ),
			array( 'label' => __( 'Theme and plugin file editor is off', 'secureglut' ), 'pass' => (bool) $s['hd_file_editor'] || ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ), 'weight' => 8, 'page' => 'hardening', 'hint' => __( 'Prevent code edits from the dashboard.', 'secureglut' ) ),
			array( 'label' => __( 'User names cannot be enumerated', 'secureglut' ), 'pass' => (bool) $s['hd_user_enum'], 'weight' => 6, 'page' => 'hardening', 'hint' => __( 'Hide user lists from visitors.', 'secureglut' ) ),
			array( 'label' => __( 'XML-RPC is disabled', 'secureglut' ), 'pass' => (bool) $s['hd_xmlrpc'], 'weight' => 6, 'page' => 'hardening', 'hint' => __( 'Disable it unless an app needs it.', 'secureglut' ) ),
			array( 'label' => __( 'Security headers are sent', 'secureglut' ), 'pass' => (bool) $s['hdr_nosniff'] && '' !== $s['hdr_frame'], 'weight' => 8, 'page' => 'headers', 'hint' => __( 'Send X-Frame-Options and nosniff.', 'secureglut' ) ),
			array( 'label' => __( 'The site uses HTTPS', 'secureglut' ), 'pass' => is_ssl() || 0 === strpos( home_url(), 'https://' ), 'weight' => 8, 'page' => 'settings', 'hint' => __( 'Install an SSL certificate and use https:// URLs.', 'secureglut' ) ),
			array( 'label' => __( 'No user is called "admin"', 'secureglut' ), 'pass' => ! username_exists( 'admin' ), 'weight' => 6, 'page' => '', 'hint' => __( 'Create a new administrator and delete "admin".', 'secureglut' ) ),
			array( 'label' => __( 'WordPress is up to date', 'secureglut' ), 'pass' => $latest, 'weight' => 8, 'page' => '', 'hint' => __( 'Update WordPress.', 'secureglut' ) ),
			array( 'label' => __( 'PHP version is supported (8.1+)', 'secureglut' ), 'pass' => version_compare( PHP_VERSION, '8.1', '>=' ), 'weight' => 6, 'page' => '', 'hint' => __( 'Ask your host to upgrade PHP.', 'secureglut' ) ),
			array( 'label' => __( 'Errors are not shown to visitors', 'secureglut' ), 'pass' => ! ( defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ) ), 'weight' => 4, 'page' => '', 'hint' => __( 'Set WP_DEBUG_DISPLAY to false.', 'secureglut' ) ),
			array( 'label' => __( 'Core files verified in the last 30 days', 'secureglut' ), 'pass' => $int_ok, 'weight' => 8, 'page' => 'integrity', 'hint' => __( 'Run a file integrity scan.', 'secureglut' ) ),
		);

		/**
		 * Add-ons add checks to the score.
		 *
		 * @param array $checks Checks.
		 */
		return apply_filters( 'secureglut_security_checks', $checks );
	}

	/** Dashboard screen. */
	public static function dashboard() {
		$checks = self::checks();
		$total  = 0;
		$earned = 0;
		foreach ( $checks as $c ) {
			$total  += $c['weight'];
			$earned += $c['pass'] ? $c['weight'] : 0;
		}
		$score = $total ? (int) round( $earned / $total * 100 ) : 0;
		$tone  = $score >= 80 ? 'ok' : ( $score >= 50 ? 'warn' : 'bad' );
		$since = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

		echo '<div class="sg-stats">';
		SecureGlut_UI::stat( __( 'Events (24h)', 'secureglut' ), number_format_i18n( SecureGlut_Log::count_since( $since ) ), 'list' );
		SecureGlut_UI::stat( __( 'Failed logins (24h)', 'secureglut' ), number_format_i18n( SecureGlut_Log::count_since( $since, 'login_failed' ) ), 'user', 'warn' );
		SecureGlut_UI::stat( __( 'Requests blocked (24h)', 'secureglut' ), number_format_i18n( SecureGlut_Log::count_since( $since, 'firewall_block' ) ), 'flame', 'bad' );
		SecureGlut_UI::stat( __( 'Active lockouts', 'secureglut' ), number_format_i18n( count( SecureGlut_Login::active_lockouts() ) ), 'lock' );
		echo '</div>';

		echo '<div class="sg-grid-2">';
		SecureGlut_UI::card_start( __( 'Security score', 'secureglut' ), __( 'Based on the protections enabled and the state of your site.', 'secureglut' ) );
		$circ = 2 * M_PI * 52;
		echo '<div class="sg-score sg-score-' . esc_attr( $tone ) . '"><div class="sg-score-ring"><svg viewBox="0 0 120 120" width="150" height="150"><circle cx="60" cy="60" r="52" class="sg-ring-bg"/><circle cx="60" cy="60" r="52" class="sg-ring-fg" stroke-dasharray="' . esc_attr( round( $circ * $score / 100, 1 ) . ' ' . round( $circ, 1 ) ) . '" transform="rotate(-90 60 60)"/></svg><div class="sg-score-num">' . (int) $score . '<small>/100</small></div></div>';
		echo '<div class="sg-score-text"><strong>' . esc_html( $score >= 80 ? __( 'Well protected', 'secureglut' ) : ( $score >= 50 ? __( 'Room to improve', 'secureglut' ) : __( 'Needs attention', 'secureglut' ) ) ) . '</strong><p>' . esc_html( sprintf( /* translators: 1: passed 2: total */ __( '%1$d of %2$d checks passed.', 'secureglut' ), count( array_filter( wp_list_pluck( $checks, 'pass' ) ) ), count( $checks ) ) ) . '</p></div></div>';
		SecureGlut_UI::card_end();

		SecureGlut_UI::card_start( __( 'Security checklist', 'secureglut' ), __( 'Fix the red items first.', 'secureglut' ) );
		usort(
			$checks,
			static function ( $a, $b ) {
				return (int) $a['pass'] - (int) $b['pass'];
			}
		);
		echo '<ul class="sg-checks">';
		foreach ( $checks as $c ) {
			echo wp_kses( '<li class="' . ( $c['pass'] ? 'pass' : 'fail' ) . '"><span class="sg-check-ico">' . SecureGlut_UI::icon( $c['pass'] ? 'check' : 'alert', 14 ) . '</span><span class="sg-check-text">' . esc_html( $c['label'] ), SecureGlut_UI::allowed_html() );
			if ( ! $c['pass'] ) {
				echo '<small>' . esc_html( $c['hint'] ) . '</small>';
			}
			echo '</span>';
			if ( ! $c['pass'] && ! empty( $c['page'] ) ) {
				echo '<a class="sg-link" href="' . esc_url( SecureGlut_Admin::url( $c['page'] ) ) . '">' . esc_html__( 'Fix', 'secureglut' ) . '</a>';
			}
			echo '</li>';
		}
		echo '</ul>';
		SecureGlut_UI::card_end();
		echo '</div>';

		SecureGlut_UI::card_start( __( 'Recent activity', 'secureglut' ), '', '<a class="sg-link" href="' . esc_url( SecureGlut_Admin::url( 'activity' ) ) . '">' . esc_html__( 'View all', 'secureglut' ) . '</a>' );
		$q = SecureGlut_Log::query( array( 'per_page' => 8 ) );
		self::log_table( $q['items'], false );
		SecureGlut_UI::card_end();
	}

	/* ── Hardening ────────────────────────────────────────────────────────── */

	/** Hardening screen. */
	public static function hardening() {
		SecureGlut_UI::form_start( 'hardening' );
		SecureGlut_UI::card_start( __( 'WordPress', 'secureglut' ), __( 'Applied by PHP on every request. No server access needed.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_file_editor', __( 'Disable the theme and plugin file editor', 'secureglut' ), __( 'A hacked admin account can no longer inject code from Appearance › Theme File Editor.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_xmlrpc', __( 'Disable XML-RPC', 'secureglut' ), __( 'Stops xmlrpc.php brute-force and pingback abuse. Leave off if you use the WordPress mobile app or Jetpack.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_wp_version', __( 'Hide the WordPress version', 'secureglut' ), __( 'Removes the generator tag and ?ver= from scripts and styles.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_user_enum', __( 'Block user enumeration', 'secureglut' ), __( 'Redirects ?author=1 scans and hides the REST user list from visitors.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_login_errors', __( 'Generic login errors', 'secureglut' ), __( 'Does not reveal whether the username or the password was wrong.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_app_passwords', __( 'Disable application passwords', 'secureglut' ), __( 'Turns off REST API application passwords if nothing uses them.', 'secureglut' ) );
		SecureGlut_UI::card_end();

		SecureGlut_UI::card_start( __( 'Server rules (.htaccess)', 'secureglut' ), __( 'Written between SecureGlut markers and removed when you switch them off or deactivate the plugin.', 'secureglut' ) );
		if ( ! SecureGlut_Utils::is_apache() ) {
			$server = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : 'unknown';
			/* translators: %s: server software */
			SecureGlut_UI::notice( sprintf( esc_html__( 'Your server (%s) does not read .htaccess files. These switches have no effect here; add equivalent rules to your server configuration.', 'secureglut' ), esc_html( $server ) ), 'warn' );
		}
		SecureGlut_UI::switch_row( 'hd_dir_browsing', __( 'Disable directory browsing', 'secureglut' ), __( 'Visitors cannot list the files of a folder without an index file.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_sensitive_files', __( 'Block access to sensitive files', 'secureglut' ), __( 'wp-config.php, .env, .git, debug.log, readme.html and license.txt return 403.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hd_php_uploads', __( 'Block PHP execution in uploads', 'secureglut' ), __( 'Uploaded files can never run as code. Turn off if a plugin legitimately serves PHP from uploads.', 'secureglut' ) );
		SecureGlut_UI::card_end();
		SecureGlut_UI::form_end();
	}

	/* ── Login ────────────────────────────────────────────────────────────── */

	/** Login protection screen. */
	public static function login() {
		SecureGlut_UI::form_start( 'login' );
		SecureGlut_UI::card_start( __( 'Attempt limiting', 'secureglut' ), __( 'Lock an IP address out after repeated failed logins.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'login_limit', __( 'Limit login attempts', 'secureglut' ), __( 'Applies to the login form, XML-RPC and REST authentication.', 'secureglut' ) );
		SecureGlut_UI::number_row( 'login_max_attempts', __( 'Allowed attempts', 'secureglut' ), __( 'Failed logins before the IP is locked out.', 'secureglut' ), __( 'attempts', 'secureglut' ) );
		SecureGlut_UI::number_row( 'login_window', __( 'Counting window', 'secureglut' ), __( 'Attempts older than this are forgotten.', 'secureglut' ), __( 'minutes', 'secureglut' ) );
		SecureGlut_UI::number_row( 'login_lockout', __( 'Lockout length', 'secureglut' ), __( 'How long a locked IP must wait.', 'secureglut' ), __( 'minutes', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'login_progressive', __( 'Progressive lockouts', 'secureglut' ), __( 'Each repeat offence doubles the lockout (up to 7 days).', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'login_notify', __( 'Email me on lockout', 'secureglut' ), __( 'Sent to the alert email in Settings (or the admin email).', 'secureglut' ) );
		SecureGlut_UI::card_end();

		SecureGlut_UI::card_start( __( 'Bot trap', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'login_honeypot', __( 'Honeypot field', 'secureglut' ), __( 'Adds an invisible field to the login form. Bots fill it in, people never see it.', 'secureglut' ) );
		SecureGlut_UI::card_end();
		SecureGlut_UI::form_end();

		SecureGlut_UI::card_start( __( 'Currently locked out', 'secureglut' ), __( 'IP addresses that cannot sign in right now.', 'secureglut' ) );
		$locks = SecureGlut_Login::active_lockouts();
		if ( ! $locks ) {
			echo '<p class="sg-empty">' . esc_html__( 'No active lockouts.', 'secureglut' ) . '</p>';
		} else {
			echo '<table class="sg-table"><thead><tr><th>' . esc_html__( 'IP address', 'secureglut' ) . '</th><th>' . esc_html__( 'Last username', 'secureglut' ) . '</th><th>' . esc_html__( 'Offences', 'secureglut' ) . '</th><th>' . esc_html__( 'Unlocks in', 'secureglut' ) . '</th><th></th></tr></thead><tbody>';
			foreach ( $locks as $l ) {
				echo '<tr><td><code>' . esc_html( $l->ip ) . '</code></td><td>' . esc_html( $l->last_username ) . '</td><td>' . (int) $l->strikes . '</td><td>' . esc_html( human_time_diff( time(), (int) $l->locked_until ) ) . '</td><td class="sg-actions">';
				SecureGlut_UI::action_button( 'secureglut_unlock', __( 'Unlock', 'secureglut' ), array( 'ip' => $l->ip ), 'sg-btn sg-btn-sm' );
				SecureGlut_UI::action_button( 'secureglut_block', __( 'Block', 'secureglut' ), array( 'ip' => $l->ip ), 'sg-btn sg-btn-sm sg-btn-danger', __( 'Add this IP to the firewall block list?', 'secureglut' ) );
				echo '</td></tr>';
			}
			echo '</tbody></table>';
		}
		SecureGlut_UI::card_end();
	}

	/* ── Firewall ─────────────────────────────────────────────────────────── */

	/** Firewall screen. */
	public static function firewall() {
		SecureGlut_UI::form_start( 'firewall' );
		SecureGlut_UI::card_start( __( 'Request filtering', 'secureglut' ), __( 'Checked on every request, before WordPress loads. Blocked requests get a 403 and appear in the Activity Log.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'fw_enabled', __( 'Enable the firewall', 'secureglut' ), __( 'Master switch for every rule below.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'fw_bad_queries', __( 'Block malicious queries', 'secureglut' ), __( 'SQL injection, path traversal, script injection and file-inclusion patterns in the URL.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'fw_long_uri', __( 'Block very long URLs', 'secureglut' ), __( 'URLs over 2,048 characters are almost always exploit attempts.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'fw_methods', __( 'Block risky HTTP methods', 'secureglut' ), __( 'TRACE, TRACK and CONNECT.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'fw_bad_agents', __( 'Block scanner user agents', 'secureglut' ), __( 'Known attack tools that identify themselves.', 'secureglut' ) );
		SecureGlut_UI::textarea_row( 'fw_agent_list', __( 'User agent keywords', 'secureglut' ), __( 'One per line, case-insensitive, matched anywhere in the user agent.', 'secureglut' ), '', 5 );
		SecureGlut_UI::card_end();

		SecureGlut_UI::card_start( __( 'IP rules', 'secureglut' ) );
		/* translators: %s: IP */
		SecureGlut_UI::notice( sprintf( esc_html__( 'Your IP address is %s. Single addresses and CIDR ranges (203.0.113.0/24) are supported, one per line.', 'secureglut' ), '<code>' . esc_html( SecureGlut_Utils::ip() ) . '</code>' ), 'info' );
		SecureGlut_UI::textarea_row( 'fw_blocklist', __( 'Block list', 'secureglut' ), __( 'These addresses can never reach the site.', 'secureglut' ), "203.0.113.7\n198.51.100.0/24", 5 );
		SecureGlut_UI::textarea_row( 'fw_allowlist', __( 'Allow list', 'secureglut' ), __( 'These addresses skip every firewall and lockout rule. Add your office or home IP.', 'secureglut' ), '', 4 );
		SecureGlut_UI::card_end();

		/** Extra firewall cards (added by add-ons). */
		do_action( 'secureglut_page_firewall_form' );
		SecureGlut_UI::form_end();
	}

	/* ── Headers ──────────────────────────────────────────────────────────── */

	/** Security headers screen. */
	public static function headers() {
		SecureGlut_UI::form_start( 'headers' );
		SecureGlut_UI::card_start( __( 'Browser protections', 'secureglut' ), __( 'Sent on the front end, the login page and the dashboard.', 'secureglut' ) );
		SecureGlut_UI::select_row(
			'hdr_frame',
			__( 'X-Frame-Options', 'secureglut' ),
			__( 'Prevents other sites from showing yours in a frame (clickjacking).', 'secureglut' ),
			array(
				''           => __( 'Do not send', 'secureglut' ),
				'SAMEORIGIN' => __( 'SAMEORIGIN: only my own site', 'secureglut' ),
				'DENY'       => __( 'DENY: never', 'secureglut' ),
			)
		);
		SecureGlut_UI::switch_row( 'hdr_nosniff', __( 'X-Content-Type-Options: nosniff', 'secureglut' ), __( 'Stops browsers guessing file types.', 'secureglut' ) );
		SecureGlut_UI::select_row(
			'hdr_referrer',
			__( 'Referrer-Policy', 'secureglut' ),
			__( 'How much of the URL is shared when visitors follow a link.', 'secureglut' ),
			array(
				''                                => __( 'Do not send', 'secureglut' ),
				'no-referrer'                     => 'no-referrer',
				'same-origin'                     => 'same-origin',
				'strict-origin'                   => 'strict-origin',
				'strict-origin-when-cross-origin' => 'strict-origin-when-cross-origin',
			)
		);
		SecureGlut_UI::switch_row( 'hdr_xss', __( 'X-XSS-Protection', 'secureglut' ), __( 'Legacy filter for very old browsers. Modern browsers ignore it.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'hdr_hide_powered', __( 'Remove X-Powered-By', 'secureglut' ), __( 'Hides the PHP version header.', 'secureglut' ) );
		SecureGlut_UI::card_end();

		/** Extra header cards (added by add-ons). */
		do_action( 'secureglut_page_headers_form' );
		SecureGlut_UI::form_end();

		SecureGlut_UI::card_start( __( 'Headers sent right now', 'secureglut' ) );
		$h = SecureGlut_Headers::headers();
		if ( ! $h ) {
			echo '<p class="sg-empty">' . esc_html__( 'No security headers are enabled.', 'secureglut' ) . '</p>';
		} else {
			echo '<table class="sg-table"><tbody>';
			foreach ( $h as $name => $value ) {
				echo '<tr><td><code>' . esc_html( $name ) . '</code></td><td class="sg-break">' . esc_html( $value ) . '</td></tr>';
			}
			echo '</tbody></table>';
		}
		SecureGlut_UI::card_end();
	}

	/* ── Activity ─────────────────────────────────────────────────────────── */

	/**
	 * Log table.
	 *
	 * @param object[] $items  Rows.
	 * @param bool     $detail Show the IP column.
	 * @return void
	 */
	public static function log_table( array $items, $detail = true ) {
		if ( ! $items ) {
			echo '<p class="sg-empty">' . esc_html__( 'Nothing recorded yet.', 'secureglut' ) . '</p>';
			return;
		}
		$events = SecureGlut_Log::events();
		$tone   = array( 'info' => 'info', 'notice' => 'muted', 'warning' => 'warn', 'critical' => 'bad' );
		echo '<table class="sg-table"><thead><tr><th>' . esc_html__( 'When', 'secureglut' ) . '</th><th>' . esc_html__( 'Level', 'secureglut' ) . '</th><th>' . esc_html__( 'Event', 'secureglut' ) . '</th><th>' . esc_html__( 'Details', 'secureglut' ) . '</th>';
		if ( $detail ) {
			echo '<th>' . esc_html__( 'User', 'secureglut' ) . '</th><th>' . esc_html__( 'IP', 'secureglut' ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $items as $row ) {
			echo '<tr><td class="sg-nowrap" title="' . esc_attr( get_date_from_gmt( $row->created_gmt, 'Y-m-d H:i:s' ) ) . '">' . esc_html( SecureGlut_Utils::ago( $row->created_gmt ) ) . '</td>';
			echo wp_kses( '<td>' . SecureGlut_UI::badge( ucfirst( $row->level ), isset( $tone[ $row->level ] ) ? $tone[ $row->level ] : 'muted' ) . '</td>', SecureGlut_UI::allowed_html() );
			echo '<td class="sg-nowrap">' . esc_html( isset( $events[ $row->event ] ) ? $events[ $row->event ] : $row->event ) . '</td><td class="sg-break">' . esc_html( $row->message ) . '</td>';
			if ( $detail ) {
				echo '<td>' . esc_html( $row->username ) . '</td><td><code>' . esc_html( $row->ip ) . '</code></td>';
			}
			echo '</tr>';
		}
		echo '</tbody></table>';
	}

	/** Activity log screen. */
	public static function activity() {
		$level  = isset( $_GET['level'] ) ? sanitize_key( wp_unslash( $_GET['level'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		$event  = isset( $_GET['event'] ) ? sanitize_key( wp_unslash( $_GET['event'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		$search = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		$paged  = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1; // phpcs:ignore WordPress.Security.NonceVerification
		$per    = 25;
		$q      = SecureGlut_Log::query( array( 'level' => $level, 'event' => $event, 'search' => $search, 'page' => $paged, 'per_page' => $per ) );

		echo '<div class="sg-table-wrap">';
		echo '<form method="get" class="sg-toolbar"><input type="hidden" name="page" value="' . esc_attr( SecureGlut_Admin::slug( 'activity' ) ) . '">';
		echo '<select name="level" class="sg-input sg-input-sm"><option value="">' . esc_html__( 'All levels', 'secureglut' ) . '</option>';
		foreach ( array( 'info', 'notice', 'warning', 'critical' ) as $l ) {
			echo '<option value="' . esc_attr( $l ) . '"' . selected( $level, $l, false ) . '>' . esc_html( ucfirst( $l ) ) . '</option>';
		}
		echo '</select><select name="event" class="sg-input sg-input-sm"><option value="">' . esc_html__( 'All events', 'secureglut' ) . '</option>';
		foreach ( SecureGlut_Log::events() as $slug => $label ) {
			echo '<option value="' . esc_attr( $slug ) . '"' . selected( $event, $slug, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select><input type="search" name="s" class="sg-input sg-input-md" value="' . esc_attr( $search ) . '" placeholder="' . esc_attr__( 'Search message, user or IP', 'secureglut' ) . '"><button class="sg-btn sg-btn-primary">' . esc_html__( 'Filter', 'secureglut' ) . '</button>';
		echo '<span class="sg-toolbar-spacer"></span>';
		do_action( 'secureglut_activity_toolbar', array( 'level' => $level, 'event' => $event, 'search' => $search ) );
		echo '</form>';
		self::log_table( $q['items'] );

		$pages = (int) ceil( $q['total'] / $per );
		echo '<div class="sg-pager"><span>' . esc_html( sprintf( /* translators: %s: number of entries */ _n( '%s entry', '%s entries', $q['total'], 'secureglut' ), number_format_i18n( $q['total'] ) ) ) . '</span>';
		if ( $pages > 1 ) {
			echo '<span class="sg-pager-links">' . wp_kses_post( paginate_links( array( 'base' => add_query_arg( 'paged', '%#%' ), 'format' => '', 'current' => $paged, 'total' => $pages, 'prev_text' => '‹', 'next_text' => '›', 'type' => 'plain' ) ) ) . '</span>';
		}
		echo '</div></div>';

		echo '<div class="sg-footer-actions">';
		/* translators: %d: days */
		echo '<span class="sg-muted">' . esc_html( sprintf( __( 'Entries are kept for %d days.', 'secureglut' ), (int) SecureGlut_Settings::get( 'log_retention_days' ) ) ) . '</span>';
		SecureGlut_UI::action_button( 'secureglut_clear_log', __( 'Clear log', 'secureglut' ), array(), 'sg-btn sg-btn-danger sg-btn-sm', __( 'Delete every activity log entry?', 'secureglut' ) );
		echo '</div>';
	}

	/* ── Integrity ────────────────────────────────────────────────────────── */

	/** File integrity screen. */
	public static function integrity() {
		global $wp_version;
		$r = SecureGlut_Integrity::last();

		SecureGlut_UI::card_start(
			__( 'WordPress core scan', 'secureglut' ),
			/* translators: %s: WordPress version */
			sprintf( __( 'Compares every core file of WordPress %s with the official checksums from wordpress.org.', 'secureglut' ), $wp_version )
		);
		if ( ! $r ) {
			SecureGlut_UI::notice( esc_html__( 'No scan has been run yet.', 'secureglut' ), 'info' );
		} elseif ( $r['error'] ) {
			SecureGlut_UI::notice( esc_html( $r['error'] ), 'bad' );
		} else {
			$bad = SecureGlut_Integrity::problems( $r );
			echo '<div class="sg-stats sg-stats-3">';
			SecureGlut_UI::stat( __( 'Files checked', 'secureglut' ), number_format_i18n( $r['checked'] ), 'file' );
			SecureGlut_UI::stat( __( 'Modified or missing', 'secureglut' ), count( $r['modified'] ) + count( $r['missing'] ), 'alert', ( count( $r['modified'] ) + count( $r['missing'] ) ) ? 'bad' : 'ok' );
			SecureGlut_UI::stat( __( 'Unknown files', 'secureglut' ), count( $r['unknown'] ), 'bug', $r['unknown'] ? 'warn' : 'ok' );
			echo '</div>';
			/* translators: %s: time ago */
			echo '<p class="sg-muted">' . esc_html( sprintf( __( 'Last scan: %s', 'secureglut' ), human_time_diff( $r['time'], time() ) . ' ' . __( 'ago', 'secureglut' ) ) ) . '</p>';
			if ( ! $bad ) {
				SecureGlut_UI::notice( '<strong>' . esc_html__( 'All clear.', 'secureglut' ) . '</strong> ' . esc_html__( 'Every core file matches the official release.', 'secureglut' ), 'ok' );
			}
		}
		echo '<div class="sg-form-actions sg-left">';
		SecureGlut_UI::action_button( 'secureglut_scan', $r ? __( 'Scan again', 'secureglut' ) : __( 'Run scan', 'secureglut' ), array(), 'sg-btn sg-btn-primary' );
		echo '</div>';
		SecureGlut_UI::card_end();

		if ( $r && ! $r['error'] ) {
			$groups = array(
				'modified' => array( __( 'Modified files', 'secureglut' ), __( 'These core files differ from the official release. Reinstall WordPress from Dashboard › Updates unless you changed them on purpose.', 'secureglut' ), 'bad' ),
				'missing'  => array( __( 'Missing files', 'secureglut' ), __( 'Part of the official release but not found on disk.', 'secureglut' ), 'warn' ),
				'unknown'  => array( __( 'Unknown files', 'secureglut' ), __( 'Script or markup files inside wp-admin, wp-includes or the root that WordPress does not ship. Delete them if you do not recognise them.', 'secureglut' ), 'warn' ),
			);
			foreach ( $groups as $key => $info ) {
				if ( empty( $r[ $key ] ) ) {
					continue;
				}
				SecureGlut_UI::card_start( $info[0] . ' (' . count( $r[ $key ] ) . ')', $info[1] );
				echo '<ul class="sg-filelist">';
				foreach ( $r[ $key ] as $file ) {
					echo wp_kses( '<li>' . SecureGlut_UI::badge( $info[0], $info[2] ) . ' <code>' . esc_html( $file ) . '</code></li>', SecureGlut_UI::allowed_html() );
				}
				echo '</ul>';
				SecureGlut_UI::card_end();
			}
		}
		SecureGlut_UI::notice( esc_html__( 'Plugins and themes are not covered by this scan. SecureGlut Pro adds a malware scanner for wp-content.', 'secureglut' ), 'info' );
		do_action( 'secureglut_page_integrity_after' );
	}

	/* ── Settings ─────────────────────────────────────────────────────────── */

	/** Settings screen. */
	public static function settings() {
		SecureGlut_UI::form_start( 'settings' );
		SecureGlut_UI::card_start( __( 'Alerts and detection', 'secureglut' ) );
		SecureGlut_UI::text_row( 'alert_email', __( 'Alert email', 'secureglut' ), __( 'Where lockout and scan alerts go. Empty uses the site admin email.', 'secureglut' ), get_option( 'admin_email' ), 'email' );
		SecureGlut_UI::select_row(
			'ip_header',
			__( 'Visitor IP source', 'secureglut' ),
			/* translators: %s: detected IP */
			sprintf( __( 'Only change this behind a proxy or CDN, otherwise visitors could fake their IP. Detected now: %s', 'secureglut' ), '<code>' . esc_html( SecureGlut_Utils::ip() ) . '</code>' ),
			array(
				'REMOTE_ADDR'           => __( 'REMOTE_ADDR (direct connection)', 'secureglut' ),
				'HTTP_CF_CONNECTING_IP' => __( 'Cloudflare (CF-Connecting-IP)', 'secureglut' ),
				'HTTP_X_FORWARDED_FOR'  => __( 'X-Forwarded-For (first address)', 'secureglut' ),
				'HTTP_X_REAL_IP'        => __( 'X-Real-IP', 'secureglut' ),
			)
		);
		SecureGlut_UI::card_end();

		SecureGlut_UI::card_start( __( 'Activity log', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'log_events', __( 'Record activity', 'secureglut' ), __( 'Logins, user and plugin changes, lockouts and firewall blocks.', 'secureglut' ) );
		SecureGlut_UI::number_row( 'log_retention_days', __( 'Keep entries for', 'secureglut' ), __( 'Between 1 and 365 days.', 'secureglut' ), __( 'days', 'secureglut' ) );
		SecureGlut_UI::card_end();

		SecureGlut_UI::card_start( __( 'Appearance and data', 'secureglut' ) );
		SecureGlut_UI::color_row( 'admin_accent', __( 'Accent colour', 'secureglut' ), __( 'Buttons, switches and highlights in the SecureGlut screens.', 'secureglut' ) );
		SecureGlut_UI::switch_row( 'delete_on_uninstall', __( 'Delete all data on uninstall', 'secureglut' ), __( 'Removes settings, the activity log and lockouts when the plugin is deleted.', 'secureglut' ) );
		SecureGlut_UI::card_end();
		do_action( 'secureglut_page_settings_form' );
		SecureGlut_UI::form_end();

		SecureGlut_UI::card_start( __( 'System', 'secureglut' ) );
		global $wp_version;
		$rows = array(
			'SecureGlut' => SECUREGLUT_VERSION . ( secureglut_is_pro() ? ' (Pro add-on active)' : '' ),
			'WordPress'    => $wp_version,
			'PHP'          => PHP_VERSION,
			'Server'       => isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '—',
			'.htaccess'    => SecureGlut_Utils::is_apache() ? __( 'Supported', 'secureglut' ) : __( 'Not supported by this server', 'secureglut' ),
		);
		echo '<table class="sg-table"><tbody>';
		foreach ( $rows as $k => $v ) {
			echo '<tr><td>' . esc_html( $k ) . '</td><td>' . esc_html( $v ) . '</td></tr>';
		}
		echo '</tbody></table>';
		SecureGlut_UI::card_end();
	}
}
