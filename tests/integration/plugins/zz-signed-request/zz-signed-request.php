<?php
/**
 * Plugin Name: ZZ Signed Request
 * Description: Test fixture. Authenticates a REST request the way Jetpack does for a site-level signature: it reports success to WordPress without a user.
 */

add_filter(
	'rest_authentication_errors',
	function ( $result ) {
		return null === $result && 'valid' === ( $_SERVER['HTTP_X_TEST_SIGNATURE'] ?? '' ) ? true : $result;
	}
);
