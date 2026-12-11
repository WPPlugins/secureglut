<?php
defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

$secureglut_settings = get_option( 'secureglut_settings', array() );
if ( empty( $secureglut_settings['delete_on_uninstall'] ) ) {
	return;
}

global $wpdb;
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}secureglut_logs" ); // phpcs:ignore WordPress.DB
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}secureglut_lockouts" ); // phpcs:ignore WordPress.DB
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( 'secureglut_' ) . '%', $wpdb->esc_like( '_transient_secureglut_' ) . '%' ) ); // phpcs:ignore WordPress.DB
