<?php
// Nothing the plugin guards is stored by the page cache, and pages cached while the
// site was open do not outlive turning protection on.

foreach ( array( '/', '/wp-json/wp/v2/posts' ) as $path ) {
	foreach ( array( 'refused' => new Browser(), 'signed-in' => signed_in_browser() ) as $label => $visitor ) {
		$response = $visitor->request( $path );
		check( isset( $response->headers['x-test-page-cache'] ), "a $label response for $path is kept out of the page cache" );
		check( false !== strpos( implode( ',', $response->headers['cache-control'] ?? array() ), 'no-cache' ), "a $label response for $path is marked no-cache" );
	}
}

wp( 'plugin', 'deactivate', 'pressable-basic-authentication' );
wp( 'option', 'update', 'test_page_cache', 'not called' );
wp( 'option', 'update', 'test_edge_purge', 'not called' );
wp( 'plugin', 'activate', 'pressable-basic-authentication' );
check( 'cleared' === wp( 'option', 'get', 'test_page_cache' ), 'activating the plugin clears the page cache' );
check( 'basic-auth' === wp( 'option', 'get', 'test_edge_purge' ), 'activating the plugin clears the edge cache' );

wp( 'option', 'update', 'test_edge_purge', 'not called' );
( new Browser() )->request( '/' );
check( 'not called' === wp( 'option', 'get', 'test_edge_purge' ), 'the next visit does not clear the caches again' );

wp( 'plugin', 'activate', 'zz-signed-request' );
check( 'not called' === wp( 'option', 'get', 'test_edge_purge' ), 'activating another plugin leaves the caches alone' );
wp( 'plugin', 'deactivate', 'zz-signed-request' );

// An update replaces the files without activating the plugin again.
wp( 'option', 'update', 'pressable_basic_auth_version', '1.0.6', '--skip-plugins' );
( new Browser() )->request( '/' );
// Without --skip-plugins this command would itself clear the caches.
check( 'basic-auth' === wp( 'option', 'get', 'test_edge_purge', '--skip-plugins' ), 'the first visit after an update clears the caches' );
