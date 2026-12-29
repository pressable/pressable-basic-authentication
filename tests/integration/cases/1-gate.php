<?php
// Every way in without credentials is refused, and valid ones sign the user in.

$anonymous = new Browser();

foreach ( array( '/', '/wp-login.php', '/wp-admin/', '/feed/', '/?rest_route=/wp/v2/posts', '/wp-login.php/wp-json/wp/v2/', '/?x=wp-json/wp/v2' ) as $path ) {
	$response = $anonymous->request( $path );
	check( prompts( $response ) && ! leaks( $response ), "$path asks an anonymous visitor to sign in" );
}

$response = ( new Browser( 'admin:wrong' ) )->request( '/' );
check( prompts( $response ) && ! leaks( $response ), 'a wrong password is refused' );

$response = ( new Browser( 'admin:' . PASSWORD ) )->request( '/' );
check( 200 === $response->status && leaks( $response ), 'a correct password opens the site' );

$browser  = new Browser( 'admin:' . PASSWORD );
$response = $browser->request( '/wp-admin/' );
check( 200 === $response->status && false !== strpos( $response->body, 'id="wpadminbar"' ), 'a correct password opens /wp-admin/ on the first request' );

// A nonce is tied to the session, so one printed on that first page only works later
// if the page was built with the session it had just started.
$logout = logout_url( $response );
$browser->credentials = null;
$response = $browser->request( str_replace( '&basic-auth-logout=1', '', (string) $logout ) );
check( 302 === $response->status, 'a nonce printed on the first signed-in page is valid afterwards' );
