#!/usr/bin/env bash
#
# Installs a real WordPress with this plugin active, for tests/integration/run.php.
#
# Needs PHP, WP-CLI and a MySQL/MariaDB server. It DROPS the database it is given.
#
#   SITE_DIR     where to install WordPress (default: a new temporary directory)
#   SITE_URL     address it will be served on (default: http://127.0.0.1:8899)
#   WP_VERSION   WordPress version (default: latest)
#   TEST_DB_HOST, TEST_DB_NAME, TEST_DB_USER, TEST_DB_PASSWORD
#   PLUGIN_FILE  plugin file to test (default: the one in this checkout)

set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
site_dir="${SITE_DIR:-$(mktemp -d)}"
site_url="${SITE_URL:-http://127.0.0.1:8899}"
plugin_file="${PLUGIN_FILE:-$root/pressable-basic-authentication.php}"

mkdir -p "$site_dir"
cd "$site_dir"

# A reused SITE_DIR keeps its WordPress unless another version is asked for.
if [ ! -f wp-load.php ] || [ "${WP_VERSION:-$(wp core version)}" != "$(wp core version)" ]; then
	wp core download --version="${WP_VERSION:-latest}" --force --quiet
fi

# WP_ENVIRONMENT_TYPE is `local` because WordPress only offers application passwords
# over HTTPS or in a local environment, and this site is served over plain HTTP.
wp config create --force --skip-check --quiet \
	--dbhost="${TEST_DB_HOST:-127.0.0.1}" --dbname="${TEST_DB_NAME:-basic_auth_test}" \
	--dbuser="${TEST_DB_USER:-root}" --dbpass="${TEST_DB_PASSWORD:-root}" --extra-php <<'PHP'
define( 'WP_ENVIRONMENT_TYPE', 'local' );
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_DISPLAY', false );
define( 'DISABLE_WP_CRON', true );
define( 'WP_HTTP_BLOCK_EXTERNAL', true );
define( 'AUTOMATIC_UPDATER_DISABLED', true );
PHP

php -r '
	mysqli_report( MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT );
	$db = new mysqli( $argv[1], $argv[2], $argv[3] );
	$db->query( "DROP DATABASE IF EXISTS `$argv[4]`" );
	$db->query( "CREATE DATABASE `$argv[4]`" );
' "${TEST_DB_HOST:-127.0.0.1}" "${TEST_DB_USER:-root}" "${TEST_DB_PASSWORD:-root}" "${TEST_DB_NAME:-basic_auth_test}"

wp core install --url="$site_url" --title='Basic Auth test' --admin_user=admin \
	--admin_password='correct horse' --admin_email=admin@example.test --skip-email --quiet
wp rewrite structure '/%postname%/' --quiet
wp post update 1 --post_title='Private headline' --post_content='Private body text' --quiet

# WP_HTTP_BLOCK_EXTERNAL would stop the download, so fetch it outside WordPress.
if [ ! -d wp-content/plugins/user-switching ]; then
	curl -fsSL --retry 3 -o user-switching.zip https://downloads.wordpress.org/plugin/user-switching.1.13.1.zip
	php -r '$z = new ZipArchive(); $z->open( "user-switching.zip" ); $z->extractTo( "wp-content/plugins" );'
fi

cp -R "$root/tests/integration/plugins/." wp-content/plugins/
mkdir -p wp-content/mu-plugins
cp "$root"/tests/integration/mu-plugins/*.php wp-content/mu-plugins/
mkdir -p wp-content/plugins/pressable-basic-authentication
cp "$plugin_file" wp-content/plugins/pressable-basic-authentication/pressable-basic-authentication.php

wp plugin activate user-switching pressable-basic-authentication --quiet

echo "$site_dir"
