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

// The edge cache is cleared with a network request, which can fail.
$retry   = 'pressable_basic_auth_clear_edge_cache';
$retries = function () use ( $retry ) {
	return substr_count( wp( 'cron', 'event', 'list', '--field=hook' ), $retry );
};
check( 0 === $retries(), 'clearing the edge cache is not repeated when it worked' );

wp( 'option', 'update', 'test_edge_purge_fails', '1' );
wp( 'plugin', 'deactivate', 'pressable-basic-authentication' );
wp( 'plugin', 'activate', 'pressable-basic-authentication' );
check( 1 === $retries(), 'a failed clear of the edge cache is scheduled again' );
wp( 'cron', 'event', 'run', $retry );
check( 1 === $retries(), 'and again after a second failure' );

wp( 'option', 'update', 'test_edge_purge_fails', '0' );
wp( 'option', 'update', 'test_edge_purge', 'not called' );
wp( 'cron', 'event', 'run', $retry );
check( 'basic-auth' === wp( 'option', 'get', 'test_edge_purge' ), 'the scheduled attempt clears the edge cache' );
check( 0 === $retries(), 'and nothing is scheduled once it has worked' );
