<?php
/**
 * Hosting Basic Authentication
 *
 * @package HostingBasicAuthentication
 */

/*
Plugin Name: Hosting Basic Authentication
Description: Forces all users to authenticate using Basic Authentication before accessing any page.
Version: 1.0.7
Requires at least: 6.7
Requires PHP: 8.1
License: GPL2
Text Domain: hosting-basic-authentication
*/

// If this file is called directly, abort.
if ( ! defined( 'ABSPATH' ) ) {
	exit; // Prevent direct access
}

/**
 * Main plugin class
 */
class Pressable_Basic_Auth {

	/**
	 * Same as the version in the plugin header. Changing it clears the caches once on
	 * every site that updates.
	 */
	const VERSION = '1.0.7';

	/**
	 * Option holding the version that last cleared the caches on this site.
	 */
	const VERSION_OPTION = 'pressable_basic_auth_version';

	/**
	 * Network option that changes each time the plugin is activated for a whole network.
	 */
	const NETWORK_ACTIVATION_OPTION = 'pressable_basic_auth_network_activation';

	/**
	 * Option holding the time from which to clear the edge cache again. It exists only
	 * while the edge cache has not been cleared successfully.
	 */
	const EDGE_CACHE_RETRY_OPTION = 'pressable_basic_auth_edge_cache_retry';

	/**
	 * Cookie recording that the browser held no password once a logout was refused, so the
	 * next one it sends was typed. It lasts until a password is accepted or the browser
	 * closes, because the prompt can stay open for any length of time.
	 */
	const LOGOUT_COOKIE = 'pressable_basic_auth_logout';

	/**
	 * Cookie recording whether the browser may be remembering a password for this site:
	 * `held` or `none`. Missing means unknown. It lasts as long as the browser remembers
	 * a password, until it closes.
	 */
	const PASSWORD_COOKIE = 'pressable_basic_auth_password';

	/**
	 * Whether the challenge was waived only because of the path that was requested.
	 *
	 * @var bool
	 */
	private $waived_by_path = false;

	/**
	 * Whether something other than a cookie had authenticated the REST request before
	 * WordPress ran its cookie check.
	 *
	 * @var bool
	 */
	private $rest_authenticated = false;

	/**
	 * Whether this request signed the user in with a password, rather than arriving with
	 * a session.
	 *
	 * @var bool
	 */
	private $signed_in_with_password = false;

	/**
	 * Output buffer level opened by hold_output(), or 0 when none is held.
	 *
	 * @var int
	 */
	private $held_level = 0;

	/**
	 * Constructor
	 */
	public function __construct() {
		$this->hold_output();

		// Hook into WordPress before anything is outputted.
		add_action( 'plugins_loaded', array( $this, 'init' ), 1 );

		// Logout is handled on `init`, deliberately later than the rest of `init()`.
		// wp_logout() fires the `wp_logout` action, and its subscribers may rely on
		// constants their own plugin defines in a `plugins_loaded` callback. Firing it
		// from `plugins_loaded` priority 1 races that setup, and which plugin wins the
		// race depends on load order -- `active_plugins` ordering, anything filtering
		// it, and network-activated plugins, which load earlier still. User Switching
		// defines its cookie constants that way, so wherever this plugin happens to run
		// first, User Switching's `wp_logout` subscriber fatals on a constant it has
		// not defined yet. Hooking to `init` drops the dependency on load order
		// entirely: every `plugins_loaded` callback has completed by then.
		//
		// Anything printed before then would stop the logout's 401 and cookies from being
		// sent. hold_output() covers what is printed after this plugin loads, and the
		// logout discards it. Only output from a plugin loaded earlier can still do that.
		add_action( 'init', array( $this, 'handle_logout_request' ), 1 );

		// Add filter for logout URL.
		add_filter( 'logout_url', array( $this, 'modify_logout_url' ), 10, 2 );

		// Hook into login page early
		add_action( 'login_init', array( $this, 'maybe_redirect_from_login_page' ), 0 );

		// The path waiver in should_skip_auth() lets a REST request through to the point
		// where WordPress can recognise an application password, a nonce or a Jetpack
		// signature, none of which exist yet on `plugins_loaded`. These close it again.
		//
		// WordPress's own cookie check runs at 100 and returns true for an anonymous
		// request too, so what authenticated the request has to be noted before it. The
		// decision is made after it, because answering earlier would skip that check, and
		// with it the nonce validation that protects against forged requests.
		add_filter( 'rest_authentication_errors', array( $this, 'note_rest_authentication' ), 99 );
		add_filter( 'rest_authentication_errors', array( $this, 'require_rest_authentication' ), PHP_INT_MAX );

		// Not the activation hook, which WordPress runs before it marks the plugin active:
		// a visitor in between would have an open page cached again.
		add_action( 'activated_plugin', array( $this, 'handle_activation' ), 10, 2 );

		// WordPress hands a REST request to the REST API at priority 10 and exits.
		add_action( 'parse_request', array( $this, 'challenge_unless_rest' ), 11 );
	}

	/**
	 * Clears cached pages once this plugin has been activated.
	 *
	 * @param string $plugin       The plugin that was activated.
	 * @param bool   $network_wide Whether it was activated for every site of a network.
	 */
	public function handle_activation( $plugin, $network_wide = false ) {
		if ( plugin_basename( __FILE__ ) !== $plugin ) {
			return;
		}

		if ( $network_wide ) {
			// This runs on one site only. The others see the change on their next visit.
			update_site_option( self::NETWORK_ACTIVATION_OPTION, uniqid() );
		}

		$this->note_edge_cache_uncleared();
		update_option( self::VERSION_OPTION, $this->version_to_record() );
		$this->clear_page_caches();
	}

	/**
	 * Clears cached pages the first time a new version, or a new network activation, runs.
	 *
	 * An update does not activate the plugin again, and a REST answer cached while an
	 * older version left the REST API open is served without running WordPress. The
	 * option belongs to one site, so each site of a network clears its own domain.
	 */
	private function clear_page_caches_after_update() {
		$version = $this->version_to_record();

		if ( $version === get_option( self::VERSION_OPTION ) ) {
			return;
		}

		$this->note_edge_cache_uncleared();

		// True for only one of several requests that arrive together.
		if ( update_option( self::VERSION_OPTION, $version ) ) {
			$this->clear_page_caches();
		}
	}

	/**
	 * The version, followed on a network by its latest network-wide activation.
	 *
	 * @return string
	 */
	private function version_to_record() {
		return self::VERSION . ( is_multisite() ? get_site_option( self::NETWORK_ACTIVATION_OPTION, '' ) : '' );
	}

	/**
	 * Clears the page cache and the edge cache.
	 *
	 * A page cached while the site was open is served without running WordPress, so it
	 * stays public after protection is turned on until it expires.
	 */
	private function clear_page_caches() {
		// WP Cloud's page cache keeps its pages in the object cache.
		wp_cache_flush();
		$this->clear_edge_cache();
	}

	/**
	 * Records that the edge cache still has to be cleared.
	 *
	 * Done before the version is recorded. A request that dies after that would otherwise
	 * leave the pages public until they expire, with nothing to show it.
	 */
	private function note_edge_cache_uncleared() {
		update_option( self::EDGE_CACHE_RETRY_OPTION, time() + 5 * MINUTE_IN_SECONDS );
	}

	/**
	 * Clears the edge cache. The purge is a network request, so it can fail.
	 */
	private function clear_edge_cache() {
		// Provided by WP Cloud. Absent elsewhere, and on a site without an edge cache.
		$edge_cache = is_callable( array( 'Edge_Cache_Plugin', 'get_instance' ) ) ? Edge_Cache_Plugin::get_instance() : null;

		if ( ! is_callable( array( $edge_cache, 'purge_domain_now' ) ) || false !== $edge_cache->purge_domain_now( 'basic-auth' ) ) {
			delete_option( self::EDGE_CACHE_RETRY_OPTION );
		}
	}

	/**
	 * Clears the edge cache again when an earlier attempt failed.
	 *
	 * Not a scheduled event: WordPress starts those on `init`, which a visitor who is
	 * asked for a password never reaches, and WP Cloud does not run them on time itself.
	 */
	private function retry_edge_cache() {
		$due = (int) get_option( self::EDGE_CACHE_RETRY_OPTION, 0 );

		if ( ! $due || time() < $due ) {
			return;
		}

		// Skips a request that writes the same time as another. An extra purge does no harm.
		if ( update_option( self::EDGE_CACHE_RETRY_OPTION, time() + 5 * MINUTE_IN_SECONDS ) ) {
			$this->clear_edge_cache();
		}
	}

	/**
	 * Holds back anything other plugins print while they load.
	 *
	 * Output sent before the 401 stops its headers from being sent, so a single stray
	 * character in another plugin left the visitor with no prompt and no way to sign in.
	 * Only plugins loaded after this one are covered. They load in alphabetical order,
	 * and nothing here can recall output that has already gone.
	 */
	private function hold_output() {
		// While being activated in the dashboard this file loads after `plugins_loaded`,
		// so nothing would release the buffer.
		if ( did_action( 'plugins_loaded' ) ) {
			return;
		}

		if ( ! $this->is_cli_request() && ! headers_sent() && ob_start() ) {
			$this->held_level = ob_get_level();
		}
	}

	/**
	 * Passes held output on, in its original place.
	 *
	 * A later "headers already sent" warning then names this file as the source of the
	 * output, not the plugin that printed it.
	 */
	private function release_output() {
		// A plugin that opened a buffer of its own and left it open owns the top level.
		// PHP flushes both at the end of the request.
		if ( $this->held_level && ob_get_level() === $this->held_level ) {
			ob_end_flush();
		}

		$this->held_level = 0;
	}

	/**
	 * Drops held output, ahead of a response that replaces the page.
	 */
	private function discard_output() {
		while ( $this->held_level && ob_get_level() >= $this->held_level && ob_end_clean() ) {
			continue;
		}

		$this->held_level = 0;
	}

	/**
	 * Initialize the plugin
	 */
	public function init() {
		$this->clear_page_caches_after_update();
		$this->retry_edge_cache();

		if ( $this->skip_request() ) {
			if ( $this->waived_by_path ) {
				// The response may be a REST answer, or a refusal, that must not be replayed.
				// It may still be refused, so output stays held until that is decided.
				$this->prevent_caching();
				return;
			}

			// OnePress sets its cookies and redirects at a later priority, so anything
			// released now would stop them. PHP passes the output on when it exits.
			if ( $this->is_valid_onepress_login_request() ) {
				$this->note_password( $this->has_sent_password() );
			} else {
				$this->release_output();
			}

			return;
		}

		// Redirect from wp-login.php when already authenticated via Basic Auth
		$this->maybe_redirect_from_login_page();

		// Force authentication.
		$this->force_basic_authentication();

		// A logout still has a 401 to send, on `init`.
		if ( ! isset( $_GET['basic-auth-logout'] ) ) {
			$this->release_output();
		}
	}

	/**
	 * Records whether a REST request is authenticated before WordPress's cookie check.
	 *
	 * @param WP_Error|null|true $result Result of the authentication methods so far.
	 * @return WP_Error|null|true The same result.
	 */
	public function note_rest_authentication( $result ) {
		$this->rest_authenticated = true === $result;

		return $result;
	}

	/**
	 * Refuses a REST request from a caller who has not signed in.
	 *
	 * Applies to every route except Jetpack's, not only the ones exempted by path: the
	 * `rest_route` query argument overrides the path, so an exempt path can be used to
	 * reach any route. A request that another site's page makes is checked as well,
	 * whatever its address. A JSON error rather than a challenge, so that a script's request
	 * does not open a password prompt.
	 *
	 * @param WP_Error|null|true $result Result of WordPress's own authentication.
	 * @return WP_Error|null|true
	 */
	public function require_rest_authentication( $result ) {
		if ( ! $this->waived_by_path && ! $this->is_sent_by_another_site() ) {
			return $result;
		}

		// A browser adds a remembered password to a request that another site makes, and
		// WordPress asks for a nonce only when a cookie signed the user in. Treat it as
		// WordPress treats a cookie without a nonce, or that site could act as the user.
		if ( $this->signed_in_with_password && $this->is_sent_by_another_site() ) {
			wp_set_current_user( 0 );
		}

		// Output stays held: WordPress has not sent the status and headers of its answer
		// yet. PHP passes it on at the end of the request.
		if ( is_wp_error( $result ) || $this->is_rest_request_allowed() ) {
			return $result;
		}

		$this->discard_output();

		return new WP_Error(
			'pressable_basic_auth_required',
			__( 'This site requires you to sign in.', 'hosting-basic-authentication' ),
			array( 'status' => 401 )
		);
	}

	/**
	 * Whether a REST request may be answered.
	 *
	 * @return bool
	 */
	private function is_rest_request_allowed() {
		if ( $this->rest_authenticated || is_user_logged_in() ) {
			return true;
		}

		$route = $GLOBALS['wp']->query_vars['rest_route'] ?? '';

		if ( is_string( $route ) && 1 === preg_match( '#\A/jetpack(/|\z)#', $route ) ) {
			return true;
		}

		// WordPress treats a request without a nonce as anonymous even when the visitor is
		// signed in. A theme's own script reads public content that way, so a valid session
		// opens the gate, and WordPress still answers as it would any anonymous visitor.
		// Another site may send the visitor here, as a service does when it returns to a
		// plugin's callback address, because it cannot read the page that opens.
		$opens_page = 'navigate' === ( $_SERVER['HTTP_SEC_FETCH_MODE'] ?? '' );

		return ( $opens_page || ! $this->is_sent_by_another_site() ) && wp_validate_auth_cookie( '', 'logged_in' );
	}

	/**
	 * Whether a page on another site made the visitor's browser send this request.
	 *
	 * WordPress lets any origin read a REST response along with the visitor's cookies, and
	 * serves it as a script on request, so without a nonce the session alone would let
	 * another site read this one through a signed-in visitor.
	 *
	 * @return bool
	 */
	private function is_sent_by_another_site() {
		$origin = get_http_origin();

		if ( $origin ) {
			return ! is_allowed_http_origin( $origin );
		}

		// A link or a script sends no Origin header. Browsers describe it here instead, except
		// over plain HTTP and in older versions of Safari. Without that, only these two can
		// do harm: `_jsonp` answers with a script, and `_method` turns a link into a write.
		$unlabelled = isset( $_GET['_jsonp'] ) || isset( $_GET['_method'] ) ? 'unknown' : 'none';
		$sent_by    = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? $unlabelled;

		return ! in_array( $sent_by, array( 'none', 'same-origin' ), true );
	}

	/**
	 * Challenges a request that was waived as a REST request but is not one.
	 *
	 * The query string can override the route in the path, and WordPress then serves an
	 * ordinary page or feed from an exempt address.
	 */
	public function challenge_unless_rest() {
		if ( $this->waived_by_path ) {
			$this->force_basic_authentication();
			$this->release_output();
		}
	}

	/**
	 * Handles the Basic Auth logout request.
	 *
	 * Hooked to `init` rather than running with the rest of init() on
	 * `plugins_loaded` -- see the hook registration in the constructor for why.
	 */
	public function handle_logout_request() {
		if ( $this->skip_request() ) {
			return;
		}

		// A link on another site must not be able to sign the visitor out.
		if ( ! isset( $_GET['basic-auth-logout'] ) || $this->is_sent_by_another_site() ) {
			return;
		}

		$this->handle_basic_auth_logout();
	}

	/**
	 * Whether this request is outside the scope of Basic Authentication.
	 *
	 * @return bool
	 */
	private function skip_request() {
		return $this->is_ajax_request()
			|| $this->is_cron_request()
			|| $this->is_cli_request()
			|| $this->should_skip_auth();
	}

	/**
	 * Force Basic Authentication
	 */
	private function force_basic_authentication() {
		// Prevent caching of authentication requests.
		$this->prevent_caching();

		// Extract credentials from headers.
		$this->extract_basic_auth_credentials();

		// Ahead of the Super Admin return, or the password they typed goes unrecorded.
		if ( is_user_logged_in() && $this->has_sent_password() ) {
			$this->note_password( true );
		}

		// Allow Super Admins to bypass authentication.
		if ( is_multisite() && is_super_admin() ) {
			return;
		}

		// Check if the user is already logged in.
		if ( is_user_logged_in() ) {
			return;
		}

		// Check for Basic Authentication credentials.
		$auth_user = isset( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : null;
		$auth_pass = isset( $_SERVER['PHP_AUTH_PW'] ) ? $_SERVER['PHP_AUTH_PW'] : null;

		if ( ! $auth_user || ! $auth_pass ) {
			$this->log_failed_auth( 'Missing credentials' );
			$this->send_auth_headers();
		}

		// Validate credentials against WordPress users table.
		$user = wp_authenticate( $auth_user, $auth_pass );
		if ( is_wp_error( $user ) ) {
			$this->log_failed_auth( "Invalid credentials for user: $auth_user" );
			$this->send_auth_headers();
		}

		// A request asking to log out must still clear the authentication gate above --
		// that is what keeps an anonymous caller from reaching wp_logout() -- but it must
		// not be given a session that handle_logout_request() discards moments later on
		// `init`. Establishing one fires set_auth_cookie and set_logged_in_cookie on what
		// is only ever a logout, which an audit or session-tracking plugin can reasonably
		// record as a real login.
		//
		// The exception is the visitor who typed their password at the prompt the logout
		// itself produced. The browser sends that to the logout address, so treating it as
		// one more logout refuses a correct password for as long as they keep trying.
		if ( isset( $_GET['basic-auth-logout'] ) && isset( $_COOKIE[ self::LOGOUT_COOKIE ] ) ) {
			$this->sign_in_user( $user );
			$this->discard_output();
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}

		// Skipping wp_set_current_user() as well as the cookies is correct, not a
		// shortcut: execution only reaches here when nobody is logged in -- a live session
		// returns above -- so there is no established identity for the following
		// wp_logout() to report. It passes whatever get_current_user_id() actually holds,
		// which is 0, instead of one this method manufactured moments earlier purely to
		// tear it down again.
		//
		// Placement is load-bearing in both directions. Above the credential handling this
		// would skip the 401 as well, readmitting the unauthenticated caller it exists to
		// exclude; below the cookie calls it would do nothing at all.
		if ( isset( $_GET['basic-auth-logout'] ) ) {
			return;
		}

		// Log the user in programmatically.
		$this->sign_in_user( $user );
	}

	/**
	 * Starts a WordPress session for a user whose password has been checked.
	 *
	 * @param WP_User $user The user.
	 */
	private function sign_in_user( $user ) {
		// The cookies only reach PHP on the next request. Without them in place now,
		// wp-admin sees no session and redirects to the login page, and every nonce printed
		// on this page belongs to no session and fails when it is used.
		$cookies = array();
		$collect = function ( $cookie, $expire, $expiration, $user_id, $scheme ) use ( &$cookies ) {
			$names = array(
				'auth'        => AUTH_COOKIE,
				'secure_auth' => SECURE_AUTH_COOKIE,
				'logged_in'   => LOGGED_IN_COOKIE,
			);

			if ( isset( $names[ $scheme ] ) ) {
				$cookies[ $names[ $scheme ] ] = $cookie;
			}
		};

		add_action( 'set_auth_cookie', $collect, 10, 5 );
		add_action( 'set_logged_in_cookie', $collect, 10, 5 );

		$this->signed_in_with_password = true;
		$this->note_password( true );

		if ( isset( $_COOKIE[ self::LOGOUT_COOKIE ] ) ) {
			$this->set_cookie( self::LOGOUT_COOKIE, '', 1 );
		}

		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID );

		remove_action( 'set_auth_cookie', $collect, 10 );
		remove_action( 'set_logged_in_cookie', $collect, 10 );

		// WordPress announces the cookies before a filter can stop them being sent. One the
		// browser never receives must not look like a session here.
		$sent = implode( "\n", headers_list() );

		foreach ( $cookies as $name => $cookie ) {
			if ( false !== stripos( $sent, "Set-Cookie: $name=" ) ) {
				$_COOKIE[ $name ] = $cookie;
			}
		}
	}

	/**
	 * Whether the browser sent a user name and password with this request.
	 *
	 * @return bool
	 */
	private function has_sent_password() {
		return ! empty( $_SERVER['PHP_AUTH_USER'] ) && ! empty( $_SERVER['PHP_AUTH_PW'] );
	}

	/**
	 * Records whether the browser may be remembering a password.
	 *
	 * Once it may be, only a refused password shows that it no longer is: a browser can
	 * hold one for some addresses of the site and not send it to others.
	 *
	 * @param bool $held Whether the browser holds a password.
	 */
	private function note_password( $held ) {
		$noted = $_COOKIE[ self::PASSWORD_COOKIE ] ?? '';

		if ( 'held' !== $noted && ( $held || 'none' !== $noted ) ) {
			$this->set_cookie( self::PASSWORD_COOKIE, $held ? 'held' : 'none', 0 );
		}
	}

	/**
	 * Sends a cookie that only this plugin reads.
	 *
	 * @param string $name    Cookie name.
	 * @param string $value   Cookie value.
	 * @param int    $expires When it expires, or 0 for when the browser closes.
	 */
	private function set_cookie( $name, $value, $expires ) {
		setcookie(
			$name,
			$value,
			array(
				'expires'  => $expires,
				'path'     => COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => (string) COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Logs failed authentication attempts to the error log.
	 *
	 * @param string $message The message to log.
	 */
	private function log_failed_auth( $message ) {
		error_log(
			sprintf(
				'[%s] Basic Auth Failed: %s',
				gmdate( 'Y-m-d H:i:s' ),
				$message
			)
		);
	}

	/**
     * Check if the current request should skip authentication
     *
     * @return bool
     */
    private function should_skip_auth() {
        // REST rewrite targets only. xmlrpc.php is deliberately NOT in this list --
        // it is matched on SCRIPT_NAME below, which is authoritative in a way a
        // requested path is not.
        $excluded_endpoints = array(
            'wp-json/jetpack',
            'wp-json/wp/v2',
            'wp-json/wp/v3'
        );

        // Get current request details
        $request_uri = $_SERVER['REQUEST_URI'] ?? '';
        $script_name = $_SERVER['SCRIPT_NAME'] ?? '';

        // SCRIPT_NAME is the script the server actually resolved, so this holds
        // however the caller spelled the request.
        if (basename($script_name) === 'xmlrpc.php') {
            return true;
        }

        // Everything below matches the REQUESTED path, which is not necessarily
        // what the server serves. Three spellings made a gated page look like an
        // excluded endpoint, each waiving authentication entirely and allowing a
        // full WordPress sign-in with no credentials:
        //
        //   /?x=wp-json/wp/v2             query string read as part of the path
        //   /xmlrpc.php/../wp-login.php   `..` resolved by the server afterwards
        //   /wp-login.php/wp-json/wp/v2/  trailing segments land in PATH_INFO
        //
        // The guards below are written against the general fault rather than those
        // three shapes: the endpoints above are rewrite targets, so they only mean
        // anything when the server routes the request to index.php. Decoded first,
        // because the server decodes before it resolves.
        // The query and fragment are cut by hand rather than with parse_url(), which
        // reads a target beginning `//` as a protocol-relative URL and discards the
        // first segment as an authority. `//wp-login.php/wp-json/wp/v2/` parsed to
        // `/wp-json/wp/v2/` -- the script vanished, leaving nothing before the
        // endpoint to object to -- while the server preserved the target, executed
        // wp-login.php and passed the rest as PATH_INFO. That served the login form
        // and allowed a full WordPress sign-in with no Basic Auth at all. Collapsing
        // the leading slashes afterwards is what makes the resulting path comparable.
        $cut          = strcspn($request_uri, '?#');
        $request_path = rawurldecode('/' . ltrim(substr($request_uri, 0, $cut), '/'));
        $haystack     = rtrim($request_path, '/') . '/';

        // A `.` or `..` segment means the path resolves to something other than what
        // it reads as, so nothing in it can be trusted to name a destination.
        $has_traversal = false;

        foreach (explode('/', $haystack) as $segment) {
            if ('.' === $segment || '..' === $segment) {
                $has_traversal = true;
                break;
            }
        }

        // Check all excluded endpoints. Anchored on a slash at both ends so a needle
        // matches whole path segments -- `/notwp-json/wp/v2` must not satisfy
        // `wp-json/wp/v2` -- but not anchored at the start of the path, because a
        // subdirectory or multisite subsite install serves these below a prefix.
        if (!$has_traversal) {
            foreach ($excluded_endpoints as $endpoint) {
                $position = strpos($haystack, '/' . trim($endpoint, '/') . '/');

                if (false !== $position && !$this->path_runs_another_script(substr($haystack, 0, $position))) {
                    $this->waived_by_path = true;
                    return true;
                }
            }
        }

        // Check WordPress constants. xmlrpc.php and the REST bootstrap define these
        // themselves, so they are evidence from the request's own execution rather
        // than from how it was spelled.
        if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
            return true;
        }

        if (defined('REST_REQUEST') && REST_REQUEST) {
            return true;
        }

        if ($this->is_valid_onepress_login_request()) {
            return true;
        }

        return false;
    }

	/**
	 * Whether this is a MyPressable WP Admin one-click login carrying a valid token.
	 *
	 * MyPressable sends the user to `wp-login.php?mpcp_token=…`, and the Pressable
	 * OnePress Login plugin validates that token on `plugins_loaded` priority 10. This
	 * plugin challenges on priority 1 and exits, so without this waiver the token is
	 * never seen and the one-click login can only ever end in a credential prompt.
	 *
	 * The waiver repeats OnePress's own checks -- stored token present, unexpired,
	 * same user agent, matching secret -- and is deliberately narrower than OnePress
	 * (the token must arrive in the query string, in exactly four parts), so it admits
	 * only requests OnePress will then log in. It is read-only: OnePress deletes the
	 * stored token as it consumes it, which keeps the token single-use, so a replayed
	 * URL fails here and is challenged as usual.
	 *
	 * OnePress registers on, and reads, `$_REQUEST`, which at `plugins_loaded` is still
	 * PHP's own, built from `request_order`. The query-string token must also be the
	 * one `$_REQUEST` holds. Otherwise a `request_order` without G would let wp-login.php
	 * through with OnePress never handling it, and a body value overriding the query one
	 * would have OnePress consume a token the waiver never checked.
	 *
	 * OnePress must also be ready to handle the request, or nothing would consume the
	 * token and the waiver would only expose the password form: loaded, and not stood
	 * down by its own readiness guard, which is repeated here in full. skip_request()
	 * does not make it redundant: it reads the DOING_AJAX and DOING_CRON constants,
	 * while OnePress reads wp_doing_ajax() and wp_doing_cron(), which are filterable.
	 * Every active plugin file is included before `plugins_loaded` fires, so the class
	 * check does not depend on load order.
	 *
	 * `$_GET`, `$_REQUEST` and `$_SERVER` are read raw on purpose: wp_magic_quotes()
	 * only runs after `plugins_loaded`, so nothing has been slashed yet and
	 * wp_unslash() would corrupt a value rather than restore it. That is also how
	 * OnePress reads them.
	 *
	 * @return bool
	 */
	private function is_valid_onepress_login_request() {
		if ( ! class_exists( 'Pressable_OnePress_Login_Plugin', false ) ) {
			return false;
		}

		if ( wp_installing() || wp_doing_cron() || wp_doing_ajax() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return false;
		}

		if ( 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) ) {
			return false;
		}

		$encoded = $_GET['mpcp_token'] ?? null;

		// A genuine token encodes about 120 bytes to about 160 characters. The cap bounds
		// the decoding and splitting below, which run before any authentication.
		if ( ! is_string( $encoded ) || '' === $encoded || strlen( $encoded ) > 256 ) {
			return false;
		}

		if ( ( $_REQUEST['mpcp_token'] ?? null ) !== $encoded ) {
			return false;
		}

		// MyPressable encodes URL-safe and unpadded, so map it to the standard alphabet.
		// Strict mode returns false on any character outside that alphabet instead of
		// silently discarding it; it still accepts padding and skips whitespace.
		$decoded = base64_decode( strtr( $encoded, '-_', '+/' ), true );

		if ( false === $decoded ) {
			return false;
		}

		// "<wp_user_id>-<secret>-<site_id>-<md5(user agent)>"; none of the parts can
		// contain a hyphen, so any other count is not a token MyPressable minted.
		$parts = explode( '-', $decoded );

		if ( 4 !== count( $parts ) || 1 !== preg_match( '/\A[0-9]+\z/', $parts[0] ) ) {
			return false;
		}

		list( $user_id, $secret, , $user_agent_hash ) = $parts;

		$stored = get_user_meta( (int) $user_id, 'mpcp_auth_token', true );

		if ( ! is_array( $stored ) || ! isset( $stored['value'], $stored['exp'] )
			|| ! is_string( $stored['value'] ) || ! is_numeric( $stored['exp'] ) ) {
			return false;
		}

		if ( (int) $stored['exp'] < time() ) {
			return false;
		}

		$user_agent = $_SERVER['HTTP_USER_AGENT'] ?? null;

		if ( ! is_string( $user_agent ) || ! hash_equals( md5( $user_agent ), $user_agent_hash ) ) {
			return false;
		}

		return hash_equals( $stored['value'], md5( $secret ) );
	}

    /**
     * Whether a path prefix names a script the server would execute.
     *
     * Only what sits BEFORE an excluded endpoint is asked about. A `.php` segment
     * there means the server runs that script and hands the endpoint to it as
     * PATH_INFO, so the endpoint is decoration on a gated page:
     * `/wp-login.php/wp-json/wp/v2/` served the login form and allowed a full
     * WordPress sign-in with no Basic Auth at all.
     *
     * A `.php` segment AFTER the endpoint is part of the REST route itself --
     * `/wp-json/wp/v2/custom-route.php` is routed to index.php and dispatched to
     * the REST API -- so an earlier version of this check, which scanned the whole
     * path, wrongly demanded authentication for a valid REST request.
     *
     * Known limitation, accepted deliberately: a WordPress install inside a
     * DIRECTORY named `*.php` has a prefix that reads like a script but is not one,
     * so REST under it is challenged rather than excluded. Separating the two needs
     * either the absence of PATH_INFO as evidence -- trusting a variable's absence,
     * which turns this fail-closed edge case into a fail-open one wherever the SAPI
     * does not populate it -- or a filesystem lookup that a subdirectory install
     * defeats anyway. Refusing a REST request under a pathologically named directory
     * is the cheaper error of the two.
     *
     * @param string $prefix The portion of the request path preceding the endpoint.
     * @return bool
     */
    private function path_runs_another_script($prefix) {
        foreach (explode('/', $prefix) as $segment) {
            if ('.php' === strtolower(substr($segment, -4))) {
                return true;
            }
        }

        return false;
    }

	/**
	 * Sends authentication headers.
	 */
	private function send_auth_headers() {
		$this->discard_output();
		header( 'WWW-Authenticate: Basic realm="Restricted Area"' );
		header( 'HTTP/1.1 401 Unauthorized' );
		echo '<h1>' . esc_html__( 'Authentication Required', 'pressable-basic-auth' ) . '</h1>';
		exit;
	}

	/**
	 * Use getallheaders() for Servers That Strip Authorization Headers
	 */
	private function extract_basic_auth_credentials() {
		if ( ! empty( $_SERVER['PHP_AUTH_USER'] ) && ! empty( $_SERVER['PHP_AUTH_PW'] ) ) {
			return;
		}

		// Attempt to fetch credentials from Authorization header.
		$auth_header = $this->get_authorization_header();

		if ( ! $auth_header ) {
			return;
		}

		if ( 0 === stripos( $auth_header, 'basic ' ) ) {
			$auth_encoded = substr( $auth_header, 6 );
			$auth_decoded = base64_decode( $auth_encoded );
			if ( $auth_decoded && strpos( $auth_decoded, ':' ) !== false ) {
				list( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] ) = explode( ':', $auth_decoded, 2 );
			}
		}
	}

	/**
	 * Get the authorization header
	 *
	 * @return string|null The authorization header value or null
	 */
	private function get_authorization_header() {
		if ( function_exists( 'getallheaders' ) ) {
			$headers = getallheaders();

			// Check for Authorization header (case-insensitive).
			foreach ( $headers as $key => $value ) {
				if ( strtolower( $key ) === 'authorization' ) {
					return $value;
				}
			}
		}

		// Try common alternative locations.
		if ( isset( $_SERVER['HTTP_AUTHORIZATION'] ) ) {
			return wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] );
		} elseif ( isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) {
			return wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] );
		}

		return null;
	}

	/**
	 * Ends the WordPress session and makes the browser drop its password.
	 *
	 * A browser forgets a password only when the server refuses it, so a logout has to
	 * answer 401, and the browser answers that with a prompt on this same address.
	 */
	private function handle_basic_auth_logout() {
		$this->discard_output();
		wp_logout();

		// The next password sent here counts as a new sign-in only once the browser holds
		// none. When it sent none, because the session was enough, it may still hold one and
		// answer the 401 with it unasked; accepting that would undo the logout. A visitor who
		// came from the WP Admin button has usually never typed one.
		$sent = $this->has_sent_password();

		if ( $sent || 'none' === ( $_COOKIE[ self::PASSWORD_COOKIE ] ?? '' ) ) {
			$this->set_cookie( self::LOGOUT_COOKIE, '1', 0 );
		} else {
			$this->set_cookie( self::LOGOUT_COOKIE, '', 1 );
		}

		if ( $sent ) {
			$this->set_cookie( self::PASSWORD_COOKIE, 'none', 0 );
		}

		header( 'WWW-Authenticate: Basic realm="Restricted Area"' );
		header( 'HTTP/1.1 401 Unauthorized' );

		// Shown to someone who cancels the prompt.
		echo '<h1>' . esc_html__( 'You have been signed out', 'hosting-basic-authentication' ) . '</h1>';
		echo '<p><a href="' . esc_url( home_url( '/' ) ) . '">' . esc_html__( 'Sign in again', 'hosting-basic-authentication' ) . '</a></p>';

		exit;
	}

	/**
	 * Modifies the default WordPress logout URL to trigger Basic Auth logout.
	 *
	 * @param string $logout_url The WordPress logout URL.
	 * @param string $redirect   The redirect URL after logout.
	 * @return string Modified logout URL
	 */
	public function modify_logout_url( $logout_url, $redirect ) {
		return add_query_arg( 'basic-auth-logout', '1', $logout_url );
	}

	/**
	 * Redirects from wp-login.php to home page when user is already authenticated via Basic Auth
	 */
	public function maybe_redirect_from_login_page() {
		global $pagenow;

		// A request that asks to log out is never redirected away from the logout. This
		// guard only matters on wp-login.php, and only for a logout URL that omits
		// `action=logout` -- the URL modify_logout_url() builds always carries it. Since
		// the logout moved to `init`, this method now runs first, and without the guard
		// such a request would redirect to the home page still logged in, with no error.
		if ( isset( $_GET['basic-auth-logout'] ) ) {
			return;
		}

		// Check if we're on the login page and have Basic Auth credentials
		if ( 'wp-login.php' === $pagenow &&
		     ! empty( $_SERVER['PHP_AUTH_USER'] ) &&
		     ! empty( $_SERVER['PHP_AUTH_PW'] ) &&
		     ! isset( $_GET['action'] ) &&
		     ! isset( $_GET['loggedout'] ) &&
		     ! isset( $_POST['log'] ) ) {

			// Get appropriate home URL for either multisite or regular WordPress
			if ( is_multisite() ) {
				$redirect_url = network_home_url();

				// If we can determine the current blog, go to its home instead
				if ( isset( $_SERVER['HTTP_HOST'] ) ) {
					$blog_details = get_blog_details( array( 'domain' => $_SERVER['HTTP_HOST'] ) );
					if ( $blog_details ) {
						$redirect_url = get_home_url( $blog_details->blog_id );
					}
				}
			} else {
				$redirect_url = home_url();
			}

			// Safe redirect
			$this->discard_output();
			wp_safe_redirect( $redirect_url );
			exit;
		}
	}

	/**
	 * Prevent caching of authentication requests
	 */
	private function prevent_caching() {
		header( 'Cache-Control: no-cache, must-revalidate, max-age=0' );
		header( 'Pragma: no-cache' );
		header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT' );

		// WP Cloud's page cache stores a page despite these headers, already expired, and
		// can still serve that copy while it generates a new one.
		if ( function_exists( 'batcache_cancel' ) ) {
			batcache_cancel();
		}
	}

	/**
	 * Check if the current request is an AJAX request
	 *
	 * Matched only on the `DOING_AJAX` constant, which WordPress defines itself
	 * when `admin-ajax.php` runs -- evidence from the request's own execution that
	 * a caller cannot forge. The `X-Requested-With: XMLHttpRequest` request header
	 * was deliberately removed: it is set by the caller, so keying an auth waiver
	 * on it let any anonymous request turn Basic Auth off on any URL,
	 * `wp-login.php` included, by sending one header -- the same full bypass the
	 * `should_skip_auth()` rewrite closes for path spellings, reached with a
	 * header instead. It covered nothing the constant does not: real WordPress
	 * AJAX runs through admin-ajax.php with `DOING_AJAX` set, and the REST API is
	 * handled separately by `should_skip_auth()`. A custom endpoint that needs
	 * access sends Basic Auth like anything else.
	 *
	 * @return bool
	 */
	private function is_ajax_request() {
		return defined( 'DOING_AJAX' ) && DOING_AJAX;
	}

	/**
	 * Check if the current request is a cron request
	 *
	 * @return bool
	 */
	private function is_cron_request() {
		return defined( 'DOING_CRON' ) && DOING_CRON;
	}

	/**
	 * Check if the current request is a CLI request
	 *
	 * @return bool
	 */
	private function is_cli_request() {
		return ( 'cli' === php_sapi_name() || ( defined( 'WP_CLI' ) && WP_CLI ) );
	}
}

// Initialize the plugin.
new Pressable_Basic_Auth();
