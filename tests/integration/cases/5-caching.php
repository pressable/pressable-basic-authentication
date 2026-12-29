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

// The edge cache is cleared with a network request, which can fail. With
// --skip-plugins, because a command that loads the plugin can itself retry.
$retry_at = function () {
	return (int) wp( 'option', 'list', '--search=pressable_basic_auth_edge_cache_retry', '--field=option_value', '--skip-plugins' );
};
$visit_when_due = function () {
	wp( 'option', 'update', 'pressable_basic_auth_edge_cache_retry', '1', '--skip-plugins' );
	wp( 'option', 'update', 'test_edge_purge', 'not called', '--skip-plugins' );
	( new Browser() )->request( '/' );
	return 'basic-auth' === wp( 'option', 'get', 'test_edge_purge', '--skip-plugins' );
};
check( 0 === $retry_at(), 'clearing the edge cache is not repeated when it worked' );

wp( 'option', 'update', 'test_edge_purge_fails', '1' );
wp( 'plugin', 'deactivate', 'pressable-basic-authentication' );
wp( 'plugin', 'activate', 'pressable-basic-authentication' );
check( $retry_at() > time(), 'a failed clear of the edge cache is noted' );

wp( 'option', 'update', 'test_edge_purge', 'not called', '--skip-plugins' );
( new Browser() )->request( '/' );
check( 'not called' === wp( 'option', 'get', 'test_edge_purge', '--skip-plugins' ), 'it is not repeated on every visit' );
check( $visit_when_due(), 'a visitor who is not signed in repeats it once it is due' );
check( $retry_at() > time(), 'and a second failure is noted again' );

wp( 'option', 'update', 'test_edge_purge_fails', '0', '--skip-plugins' );
check( $visit_when_due() && 0 === $retry_at(), 'nothing is repeated once it has worked' );

wp( 'option', 'update', 'pressable_basic_auth_version', '1.0.6', '--skip-plugins' );
wp( 'option', 'update', 'test_die_after_version', '1', '--skip-plugins' );
( new Browser() )->request( '/' );
wp( 'option', 'update', 'test_die_after_version', '0', '--skip-plugins' );
check( $retry_at() > time(), 'a request that dies once the version is recorded still leaves a retry' );
check( $visit_when_due() && 0 === $retry_at(), 'and that retry clears the edge cache' );
