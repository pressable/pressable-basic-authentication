<?php
/**
 * Serves the test site from PHP's built-in web server the way a real one would:
 * existing files directly, everything else through index.php.
 *
 * @package HostingBasicAuthentication
 */

if ( 'cli-server' !== php_sapi_name() ) {
	exit( 1 );
}

$path = rawurldecode( parse_url( 'http://localhost' . $_SERVER['REQUEST_URI'], PHP_URL_PATH ) ?: '/' );
$file = $_SERVER['DOCUMENT_ROOT'] . $path;

if ( is_dir( $file ) && is_file( rtrim( $file, '/' ) . '/index.php' ) ) {
	$path = rtrim( $path, '/' ) . '/index.php';
	$file = $_SERVER['DOCUMENT_ROOT'] . $path;
}

if ( is_file( $file ) && '.php' !== substr( $file, -4 ) ) {
	return false;
}

if ( ! is_file( $file ) ) {
	$path = '/index.php';
	$file = $_SERVER['DOCUMENT_ROOT'] . $path;
}

$_SERVER['SCRIPT_NAME']     = $path;
$_SERVER['PHP_SELF']        = $path;
$_SERVER['SCRIPT_FILENAME'] = $file;

chdir( dirname( $file ) );
require $file;
