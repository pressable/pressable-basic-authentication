<?php
/**
 * Integration tests: real HTTP requests to a real WordPress running this plugin.
 *
 * The plugin waives every CLI request and depends on how WordPress core resolves
 * routes, cookies, nonces and application passwords, so stand-ins cannot show that a
 * request is really refused. Run tests/integration/setup.sh first, then:
 *
 *   php tests/integration/run.php <site directory> [<site URL>]
 *
 * It serves the site with PHP's built-in web server and needs the curl extension.
 *
 * @package HostingBasicAuthentication
 */

// See the same guard in tests/hook-registration-test.php.
if ( 'cli' !== php_sapi_name() ) {
	exit( 1 );
}

const PASSWORD = 'correct horse';

$site_dir = rtrim( $argv[1] ?? '', '/' );
$site_url = rtrim( $argv[2] ?? 'http://127.0.0.1:8899', '/' );
$failures = array();

if ( ! is_file( "$site_dir/wp-load.php" ) ) {
	fwrite( STDERR, "Usage: php tests/integration/run.php <site directory> [<site URL>]\n" );
	exit( 2 );
}

function check( $passed, $description ) {
	global $failures;

	echo ( $passed ? '  PASS  ' : '  FAIL  ' ) . $description . "\n";

	if ( ! $passed ) {
		$failures[] = $description;
	}
}

/**
 * Runs WP-CLI against the test site and returns its output.
 */
function wp( ...$arguments ) {
	global $site_dir;

	$command = 'wp --path=' . escapeshellarg( $site_dir ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $arguments ) );
	exec( $command, $output, $status );

	if ( 0 !== $status ) {
		throw new RuntimeException( "Failed: $command" );
	}

	return trim( implode( "\n", $output ) );
}

/**
 * A browser: keeps cookies, and sends the credentials it was given.
 */
class Browser {
	public $credentials;
	private $cookies = array();

	public function __construct( $credentials = null ) {
		$this->credentials = $credentials;
	}

	public function request( $path, $options = array() ) {
		global $site_url;

		$url     = 0 === strpos( $path, 'http' ) ? $path : $site_url . $path;
		$headers = $options['headers'] ?? array();
		$curl    = curl_init( $url );
		$sent    = array();

		if ( $this->cookies ) {
			$pairs = array();
			foreach ( $this->cookies as $name => $value ) {
				$pairs[] = "$name=$value";
			}
			$headers[] = 'Cookie: ' . implode( '; ', $pairs );
		}

		curl_setopt_array(
			$curl,
			array(
				CURLOPT_RETURNTRANSFER => true,
				CURLOPT_TIMEOUT        => 30,
				CURLOPT_HTTPHEADER     => $headers,
				CURLOPT_PATH_AS_IS     => true,
				CURLOPT_HEADERFUNCTION => function ( $curl, $line ) use ( &$sent ) {
					if ( false !== strpos( $line, ':' ) ) {
						list( $name, $value ) = explode( ':', $line, 2 );
						$sent[ strtolower( trim( $name ) ) ][] = trim( $value );
					}
					return strlen( $line );
				},
			)
		);

		if ( null !== $this->credentials ) {
			curl_setopt( $curl, CURLOPT_USERPWD, $this->credentials );
		}

		if ( isset( $options['body'] ) ) {
			curl_setopt( $curl, CURLOPT_POSTFIELDS, $options['body'] );
		}

		$body = curl_exec( $curl );

		if ( false === $body ) {
			throw new RuntimeException( "$url: " . curl_error( $curl ) );
		}

		foreach ( $sent['set-cookie'] ?? array() as $cookie ) {
			list( $name, $value ) = explode( '=', strtok( $cookie, ';' ), 2 );

			if ( preg_match( '/expires=([^;]+)/i', $cookie, $expires ) && strtotime( $expires[1] ) < time() ) {
				unset( $this->cookies[ $name ] );
			} else {
				$this->cookies[ $name ] = $value;
			}
		}

		return (object) array(
			'status'  => curl_getinfo( $curl, CURLINFO_RESPONSE_CODE ),
			'headers' => $sent,
			'body'    => $body,
			'json'    => json_decode( $body ),
		);
	}

	public function cookies() {
		return $this->cookies;
	}

	public function restore_cookies( $cookies ) {
		$this->cookies = $cookies;
	}
}

function prompts( $response ) {
	return 401 === $response->status && 0 === stripos( $response->headers['www-authenticate'][0] ?? '', 'Basic ' );
}

function leaks( $response ) {
	return false !== stripos( $response->body, 'Private headline' ) || false !== stripos( $response->body, 'Private body' );
}

function logout_url( $admin_page ) {
	return preg_match( '/[^"\' ]*action=logout[^"\' ]*/', $admin_page->body, $match )
		? html_entity_decode( $match[0], ENT_QUOTES )
		: null;
}

function signed_in_browser() {
	$browser = new Browser( 'admin:' . PASSWORD );
	$browser->request( '/' );

	return $browser;
}

$port = parse_url( $site_url, PHP_URL_PORT ) ?: 80;

// Another server on the port would answer the tests in place of the one started below.
if ( @fsockopen( '127.0.0.1', $port ) ) {
	fwrite( STDERR, "Port $port is already in use.\n" );
	exit( 2 );
}

$log    = tempnam( sys_get_temp_dir(), 'basic-auth-server' );
$server = proc_open(
	array( PHP_BINARY, '-d', 'output_buffering=0', '-S', "127.0.0.1:$port", '-t', $site_dir, __DIR__ . '/router.php' ),
	array( 1 => array( 'file', $log, 'a' ), 2 => array( 'file', $log, 'a' ) ),
	$pipes
);

register_shutdown_function(
	function () use ( $server ) {
		proc_terminate( $server );
	}
);

for ( $attempt = 0; $attempt < 50 && ! @fsockopen( '127.0.0.1', $port ); $attempt++ ) {
	usleep( 100000 );
}

if ( 50 === $attempt || ! proc_get_status( $server )['running'] ) {
	fwrite( STDERR, "The test server did not start:\n" . file_get_contents( $log ) );
	exit( 2 );
}

foreach ( glob( __DIR__ . '/cases/*.php' ) as $case ) {
	echo "\n" . basename( $case, '.php' ) . "\n";
	require $case;
}

$from_plugin = '/PHP (Fatal error|Warning|Notice|Deprecated):.* in \S*pressable-basic-authentication\.php(?: on line |:)\d+/';
if ( preg_match_all( $from_plugin, file_get_contents( $log ), $errors ) ) {
	check( false, "the plugin raises no PHP errors:\n        " . implode( "\n        ", array_unique( $errors[0] ) ) );
}

echo $failures ? "\n" . count( $failures ) . " failed\n" : "\nAll passed\n";
exit( $failures ? 1 : 0 );
