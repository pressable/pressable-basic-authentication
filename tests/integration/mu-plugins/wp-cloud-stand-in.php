<?php
/**
 * Test fixture. Stands in for the parts of WP Cloud's caches this plugin calls, and
 * records each call so a test can see it. It cannot print them: WordPress treats output
 * during activation as a failure.
 */

function batcache_cancel() {
	header( 'X-Test-Page-Cache: cancelled' );
}

class Edge_Cache_Plugin {
	public static function get_instance() {
		return new self();
	}

	public function purge_domain_now( $action = '' ) {
		update_option( 'test_edge_purge', $action );
		return ! get_option( 'test_edge_purge_fails' );
	}
}

// A request killed as soon as the new version has been recorded.
add_action( 'update_option_pressable_basic_auth_version', function () {
	if ( get_option( 'test_die_after_version' ) ) {
		exit;
	}
} );

// A visitor's page, cached at the last moment the plugin was still off.
add_filter( 'pre_update_option_active_plugins', function ( $plugins ) {
	wp_cache_set( 'page', 'cached', 'test' );
	return $plugins;
} );

add_action( 'activated_plugin', function () {
	update_option( 'test_page_cache', false === wp_cache_get( 'page', 'test' ) ? 'cleared' : 'kept' );
}, PHP_INT_MAX );
