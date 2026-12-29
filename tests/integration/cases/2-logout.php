<?php
// Logging out ends the session and makes the browser drop its password, and signing
// in again from the prompt that follows works.

$anonymous = new Browser();
$response  = $anonymous->request( '/wp-login.php?action=logout&basic-auth-logout=1' );
check( prompts( $response ) && false === strpos( $response->body, 'signed out' ), 'an anonymous logout request gets the challenge, not the logout' );

$response = ( new Browser( 'admin:wrong' ) )->request( '/?basic-auth-logout=1' );
check( prompts( $response ) && false === strpos( $response->body, 'signed out' ), 'a logout request with a wrong password gets the challenge, not the logout' );

// The browser sent its password with the logout request.
$browser = signed_in_browser();
$session = $browser->cookies();
$logout  = logout_url( $browser->request( '/wp-admin/' ) );
check( null !== $logout && false !== strpos( $logout, 'basic-auth-logout=1' ), 'wp-admin links to the plugin logout' );

$response = $browser->request( $logout );
check( prompts( $response ), 'logging out makes the browser drop its password' );
check( false !== strpos( $response->body, 'signed out' ), 'logging out says so to someone who cancels the prompt' );
check( false === stripos( $response->body, '<script' ), 'logging out does not send the visitor on to another prompt' );

$stale = new Browser();
$stale->restore_cookies( $session );
check( prompts( $stale->request( '/' ) ), 'the old session no longer works after logging out' );

$response = $browser->request( $logout );
check( 302 === $response->status, 'the password typed at that prompt is accepted' );
$browser->credentials = null;
$response = $browser->request( $response->headers['location'][0] ?? '/missing' );
check( 200 === $response->status && leaks( $response ), 'that password starts a new session, without being sent again' );
$browser->credentials = 'admin:' . PASSWORD;

$response = $browser->request( logout_url( $browser->request( '/wp-admin/' ) ) );
check( prompts( $response ), 'logging out a second time works too' );

$browser->credentials = 'admin:wrong';
check( prompts( $browser->request( $logout ) ), 'a wrong password after logging out is refused' );

// The browser was signed in by cookie only, but still holds the password for another
// path. It answers the challenge with it unasked, which must not undo the logout.
$browser              = signed_in_browser();
$logout               = logout_url( $browser->request( '/wp-admin/' ) );
$browser->credentials = null;
check( prompts( $browser->request( $logout ) ), 'logging out with only a session is challenged' );
$browser->credentials = 'admin:' . PASSWORD;
$response = $browser->request( $logout );
check( prompts( $response ), 'a remembered password sent automatically does not sign the user back in' );
// WordPress clears a cookie by setting it to a space.
check( ! preg_grep( '/^wordpress_logged_in_[^=]*=(?!%20|\+| )[^;]/', $response->headers['set-cookie'] ?? array() ), 'nor does it start a session first' );
check( 302 === $browser->request( $logout )->status, 'the password typed after that is accepted' );

// Signed-in visitors are redirected away from wp-login.php, which must not catch a logout.
$browser  = signed_in_browser();
$session  = $browser->cookies();
$response = $browser->request( '/wp-login.php?basic-auth-logout=1' );
check( prompts( $response ) && false !== strpos( $response->body, 'signed out' ), 'a logout at wp-login.php is not redirected' );
$stale = new Browser();
$stale->restore_cookies( $session );
check( prompts( $stale->request( '/' ) ), 'and it ends the session' );

// A link on another site.
$browser = signed_in_browser();
$browser->request( '/?basic-auth-logout=1', array( 'headers' => array( 'Sec-Fetch-Site: cross-site', 'Sec-Fetch-Mode: navigate' ) ) );
$browser->credentials = null;
check( 200 === $browser->request( '/' )->status, 'another site cannot sign the visitor out' );
