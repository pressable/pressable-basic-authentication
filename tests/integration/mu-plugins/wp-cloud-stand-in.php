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
	}
}

add_action( 'activate_plugin', function () {
	wp_cache_set( 'page', 'cached', 'test' );
} );

add_action( 'activated_plugin', function () {
	update_option( 'test_page_cache', false === wp_cache_get( 'page', 'test' ) ? 'cleared' : 'kept' );
} );
