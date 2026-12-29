=== Pressable Basic Authentication ===
Contributors: pressable
Tags: pressable, basic auth, authentication, security
Requires at least: 6.7
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 1.0.7
License: GPLv2 or later
License URI: http://www.gnu.org/licenses/gpl-2.0.html

== Description ==

The Pressable Basic Authentication plugin enforces HTTP Basic Authentication across your WordPress site, requiring users to authenticate before accessing any page. This is particularly useful for development environments, ensuring that only authorized users can view or interact with the site during development or testing phases.​

== FEATURES ==​

* Enforces HTTP Basic Authentication on all front-end and back-end pages.
* Installed on sites to restrict public access.
* Allows super administrators to bypass authentication for seamless management.
* Lets the MyPressable WP Admin button sign in: a request carrying a valid, unexpired Pressable OnePress Login token passes, while that plugin is active.
* Integrates with WordPress's authentication system for user verification.
* Requires a login for the WordPress REST API: a WordPress session or, for /wp-json/wp/v2 and /wp-json/wp/v3, an application password or a request signed by Jetpack.
* Provides a mechanism to log out of Basic Authentication sessions.​

== Frequently Asked Questions ==​

= How do I use this plugin? =​

No manual configuration is required. When accessing a protected site, you'll be prompted to enter your WordPress credentials.​

= Can I disable Basic Authentication on my site? =​

Basic Authentication is enforced on sites to protect your site during development. To remove this protection, you can promote your site to a live environment through the MyPressable Control Panel.​

= What credentials should I use to authenticate? =​

Use your WordPress username and password associated with the site. Ensure that your user account has the necessary permissions to access the site.​

== Installation ==​

No manual installation is necessary.​

== Screenshots ==​

* Initial release​

== Changelog ==

= 1.0.7 =
* Fixed: published posts, pages, comments, media links and author names could be
  read without a login through the WordPress REST API. It now needs a WordPress
  session or, for /wp-json/wp/v2 and /wp-json/wp/v3, an application password or a
  request signed by Jetpack. Jetpack's own REST endpoints are unchanged. JavaScript on another domain
  can no longer call these endpoints with an application password, because the check
  a browser makes first carries no login.
* Fixed: a page on another site could use a password the browser remembered, or an
  open session, to read published content or make changes through the REST API as
  the visitor. Such a request can no longer do either.
* Fixed: an address that begins like an exempt REST endpoint could return an
  ordinary page or feed without a login.
* Fixed: after logging out, the browser refused a correct password until the visitor
  went to another page. Signing in at that prompt now works, and cancelling it shows
  a signed-out message instead of another prompt. The password may still have to be
  entered twice when the browser was already remembering one that it did not send
  with the logout.
* Fixed: a link on another site could sign a visitor out.
* Fixed: opening /wp-admin/ directly signed the user in but sent them to the home
  page instead of the dashboard.
* Fixed: no password prompt appeared when a plugin that loads after this one printed
  something while loading. Output from a plugin that loads earlier still has to be
  fixed in that plugin.
* Fixed: pages cached before Basic Authentication was turned on stayed public until
  they expired. Activating or updating the plugin now clears the page cache and the
  edge cache, and tries the edge cache again later if clearing it fails.
* The plugin header now declares the PHP and WordPress versions it requires.

= 1.0.6 =
* Fixed: the WP Admin button in MyPressable (Pressable OnePress Login) ended in a
  Basic Authentication prompt instead of signing the user in. A one-click login
  request now passes Basic Authentication only when it carries a token the
  OnePress plugin will accept -- present, unexpired, presented with the same
  User-Agent it was issued to, and matching the stored secret -- and only while
  that plugin is active. Any other request to wp-login.php is still challenged
  unless an existing exemption applies, such as an existing WordPress session.

= 1.0.5 =
* Fixed: Basic Authentication could be bypassed entirely on any URL, with no
  credentials, by making a request to a gated page resemble one of the endpoints
  excluded from authentication -- by naming one in the query string
  (`/?x=wp-json/wp/v2`), by reaching the page through one
  (`/xmlrpc.php/../wp-login.php`), or by trailing one after it
  (`/wp-login.php/wp-json/wp/v2/`). All three served the login form and allowed a
  full WordPress sign-in, as did a request target beginning `//`
  (`//wp-login.php/wp-json/wp/v2/`). xmlrpc.php is now matched on the script the
  server actually resolved, and a REST endpoint only when nothing preceding it in
  the request path names a script the server would execute instead.
* Fixed: sending the `X-Requested-With: XMLHttpRequest` request header waived
  Basic Authentication on any URL, a full sign-in included. That header is
  caller-supplied, so it no longer counts as AJAX -- only WordPress's own
  `DOING_AJAX` constant (set by admin-ajax.php) does.
* Fixed: logging out on a site also running User Switching caused a fatal error.
* Fixed: a logout request no longer reaches wp_logout() without valid credentials.
* Fixed: a logout URL without action=logout is no longer redirected away from the
  logout while still signed in.

= 1.0.4 =
* Reverted the 1.0.3 changes pending verification. Functionally identical to 1.0.2.

= 1.0.3 =
* Deferred logout handling to init to avoid the User Switching conflict. Withdrawn
  in 1.0.4; re-issued, with the exclusion fix above, in 1.0.5.

= 1.0.2 =
* PHP 8.4 compatibility.
