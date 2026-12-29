<?php
/**
 * Plugin Name: ZZ OnePress Stand-in
 * Description: Test fixture. Signs the user in on the same hook, and with the same calls, as Pressable OnePress Login.
 */

final class Pressable_OnePress_Login_Plugin {
	public function __construct() {
		if ( 'wp-login.php' === $GLOBALS['pagenow'] && isset( $_REQUEST['mpcp_token'] ) ) {
			add_action( 'plugins_loaded', array( $this, 'handle_server_login_request' ) );
		}
	}

	public function handle_server_login_request() {
		wp_set_auth_cookie( 1 );
		wp_safe_redirect( admin_url() );
		exit;
	}
}

new Pressable_OnePress_Login_Plugin();
