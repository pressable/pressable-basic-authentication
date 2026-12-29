<?php
// The REST API needs a login like every other address, and keeps working for everyone
// who has one.

$anonymous = new Browser();

foreach ( array( '', '/posts', '/pages', '/media', '/comments', '/users', '/POSTS' ) as $route ) {
	$response = $anonymous->request( "/wp-json/wp/v2$route" );
	check(
		401 === $response->status && isset( $response->json->code ) && ! leaks( $response ),
		"/wp-json/wp/v2$route gives an anonymous caller a JSON 401"
	);
	check( ! isset( $response->headers['www-authenticate'] ), "/wp-json/wp/v2$route does not open a browser prompt" );
}

check( 401 === $anonymous->request( '/wp-json/wp/v3/posts' )->status, '/wp-json/wp/v3 needs a login' );

$response = $anonymous->request( '/wp-json/wp/v2/posts' );
check( false !== strpos( $response->headers['cache-control'][0] ?? '', 'no-cache' ), 'a refused REST request is not cacheable' );

// An exempt path is only a claim about where the request goes. The query string can
// send it somewhere else.
foreach (
	array(
		'/wp-json/jetpack/v4/x?rest_route=/wp/v2/posts',
		'/wp-json/wp/v2/posts?rest_route=&feed=rss2',
		'/wp-json/wp/v2/posts?rest_route=&s=private',
		'/wp-json/jetpack/v4/x?rest_route=&feed=rss2',
		'/wp-json/wp/v2/x?rest_route=/oembed/1.0/embed',
		'/wp-json/wp/v2/x?rest_route=/',
	) as $path
) {
	$response = $anonymous->request( $path );
	check( 401 === $response->status && ! leaks( $response ), "$path is refused" );
}

$response = $anonymous->request( '/wp-json/jetpack/v4/missing' );
check( 404 === $response->status, 'the Jetpack namespace still reaches the REST API' );

$application_password = wp( 'user', 'application-password', 'create', 'admin', 'test-' . uniqid(), '--porcelain' );
$client               = new Browser( "admin:$application_password" );
$response             = $client->request( '/wp-json/wp/v2/posts' );
check( 200 === $response->status && leaks( $response ), 'an application password reads posts' );
$response = $client->request( '/wp-json/wp/v2/posts', array( 'body' => array( 'title' => 'New', 'status' => 'draft' ) ) );
check( 201 === $response->status, 'an application password creates a post' );
check( 401 === ( new Browser( 'admin:nope nope nope' ) )->request( '/wp-json/wp/v2/posts' )->status, 'a wrong application password is refused' );

$browser = signed_in_browser();
preg_match( '/wpApiSettings = \{[^}]*"nonce":"([^"]+)"/', $browser->request( '/wp-admin/post-new.php' )->body, $nonce );
$nonce_header = array( 'headers' => array( 'X-WP-Nonce: ' . ( $nonce[1] ?? 'missing' ) ) );

foreach ( array( 'with' => 'admin:' . PASSWORD, 'without' => null ) as $label => $credentials ) {
	$browser->credentials = $credentials;
	$response             = $browser->request( '/wp-json/wp/v2/posts?context=edit', $nonce_header );
	check( 200 === $response->status && leaks( $response ), "the block editor reads posts $label the browser resending the password" );
	$response = $browser->request( '/wp-json/wp/v2/posts', $nonce_header + array( 'body' => array( 'title' => 'New', 'status' => 'draft' ) ) );
	check( 201 === $response->status, "the block editor saves a post $label the browser resending the password" );
}

$response = $browser->request( '/wp-json/wp/v2/posts', array( 'headers' => array( 'X-WP-Nonce: wrong' ) ) );
check( 403 === $response->status, 'a wrong nonce is still refused by WordPress' );

// A theme's own script reads public content without a nonce. WordPress then treats the
// request as anonymous, so it can read what the visitor sees on the page and no more.
$response = $browser->request( '/wp-json/wp/v2/posts' );
check( 200 === $response->status && leaks( $response ), 'a signed-in visitor reads public content without a nonce' );
check( 400 === $browser->request( '/wp-json/wp/v2/posts?status=draft' )->status, 'without a nonce WordPress still withholds drafts' );
$response = $browser->request( '/wp-json/wp/v2/posts', array( 'body' => array( 'title' => 'Forged', 'status' => 'draft' ) ) );
check( 401 === $response->status, 'without a nonce WordPress still refuses to save' );

// WordPress leaves the port out of the origins it allows.
$own_origin = 'http://' . parse_url( $site_url, PHP_URL_HOST );

foreach (
	array(
		'Origin: https://other.example'  => 401,
		'Origin: null'                   => 401,
		"Origin: $own_origin"            => 200,
		'Sec-Fetch-Site: cross-site'     => 401,
		'Sec-Fetch-Site: same-site'      => 401,
		'Sec-Fetch-Site: same-origin'    => 200,
	) as $header => $status
) {
	foreach ( array( '/wp-json/wp/v2/posts', '/?rest_route=/wp/v2/posts' ) as $path ) {
		check( $status === $browser->request( $path, array( 'headers' => array( $header ) ) )->status, "a session without a nonce gets $status for $path with \"$header\"" );
	}
}
check( 401 === $browser->request( '/wp-json/wp/v2/posts?_jsonp=read' )->status, 'a session without a nonce is not answered with a script' );

// A browser resends a remembered password with a form that another site submits, and
// WordPress asks for no nonce when the user was not signed in by a cookie.
$forged     = array( 'body' => array( 'title' => 'Forged', 'status' => 'draft' ) );
$from_other = array( 'headers' => array( 'Origin: https://other.example', 'Sec-Fetch-Site: cross-site', 'Sec-Fetch-Mode: navigate' ) );
$link       = '/?rest_route=/wp/v2/posts&_method=POST&title=Forged&status=draft';
check( 401 === ( new Browser( 'admin:' . PASSWORD ) )->request( '/?rest_route=/wp/v2/posts', $forged + $from_other )->status, 'a form on another site cannot use a remembered password' );
check( 401 === ( new Browser( 'admin:' . PASSWORD ) )->request( $link )->status, 'nor can a link that asks for a write' );
wp( 'plugin', 'activate', 'zz-signed-request' );
$response = ( new Browser( 'admin:' . PASSWORD ) )->request( '/?rest_route=/jetpack/v4/test-user', $from_other );
check( 200 === $response->status && 0 === $response->json, 'nor does it reach a Jetpack route as the user' );
wp( 'plugin', 'deactivate', 'zz-signed-request' );
$response = ( new Browser( 'admin:' . PASSWORD ) )->request( '/?rest_route=/wp/v2/posts', $forged );
check( 201 === $response->status, 'a script that sends the password itself still can' );

// A service that returns the visitor to a plugin's callback address.
$returning = array( 'headers' => array( 'Sec-Fetch-Site: cross-site', 'Sec-Fetch-Mode: navigate' ) );
check( 200 === $browser->request( '/?rest_route=/wp/v2/posts', $returning )->status, 'another site can send a signed-in visitor to a REST address' );
check( 200 === ( new Browser( 'admin:' . PASSWORD ) )->request( '/?rest_route=/wp/v2/posts', $returning )->status, 'and one whose browser signs in on the way' );
check( prompts( ( new Browser() )->request( '/?rest_route=/wp/v2/posts', $returning ) ), 'but not one who has not signed in' );
check( 401 === ( new Browser() )->request( '/wp-json/wp/v2/posts', $returning )->status, 'nor one who has not signed in to an exempt address' );

wp( 'plugin', 'activate', 'zz-signed-request' );
$response = $anonymous->request( '/wp-json/wp/v2/posts', array( 'headers' => array( 'X-Test-Signature: valid' ) ) );
check( 200 === $response->status, 'a request signed for the site, with no user, is accepted' );
check( 401 === $anonymous->request( '/wp-json/wp/v2/posts' )->status, 'an unsigned request is refused while that plugin is active' );
wp( 'plugin', 'deactivate', 'zz-signed-request' );
