<?php
// A plugin that prints something while loading must not stop the prompt or the sign-in.

// WordPress refuses to activate it the normal way, because of the output.
wp( 'eval', 'update_option( "active_plugins", array_merge( get_option( "active_plugins" ), array( "zz-stray-output/zz-stray-output.php" ) ) );' );

check( prompts( ( new Browser() )->request( '/' ) ), 'the prompt still appears' );

$browser  = new Browser( 'admin:' . PASSWORD );
$response = $browser->request( '/' );
check( 200 === $response->status && leaks( $response ), 'a correct password still opens the site' );
check( "\\\n" === substr( $response->body, 0, 2 ), 'the other plugin output is passed on unchanged' );

$browser->credentials = null;
check( 200 === $browser->request( '/' )->status, 'the session it starts is kept' );
check( prompts( $browser->request( '/?basic-auth-logout=1' ) ), 'logging out still reaches the browser' );

check( prompts( ( new Browser() )->request( '/wp-json/wp/v2/posts?rest_route=&feed=rss2' ) ), 'the prompt appears for an ordinary page behind an exempt address' );
$response = ( new Browser() )->request( '/wp-json/wp/v2/posts' );
check( 401 === $response->status && isset( $response->json->code ), 'the REST API still answers with a JSON 401' );

wp( 'plugin', 'deactivate', 'zz-stray-output' );
