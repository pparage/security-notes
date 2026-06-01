<?php
/**
 * Plugin Name: WP Security Hardening
 * Description: Restricts CORS to allowed origins, disables xmlrpc, blocks user enumeration, removes version disclosure, and adds security headers. All optional behaviors are filterable.
 * Version: 1.0.0
 * Author: ObsidianCorps
 * License: MIT
 * License URI: https://opensource.org/licenses/MIT
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Single source of truth for allowed CORS origins.
 *
 * Configure by defining WPSH_ALLOWED_ORIGINS in wp-config.php, e.g.:
 *   define('WPSH_ALLOWED_ORIGINS', ['https://example.com', 'https://www.example.com']);
 * or via the 'wpsh_allowed_origins' filter. Defaults to the site's own home URL.
 *
 * Wildcard '*' is never allowed (it is unsafe with Allow-Credentials).
 *
 * @return string[]
 */
function wpsh_allowed_origins() {
    $origins = defined('WPSH_ALLOWED_ORIGINS') ? (array) WPSH_ALLOWED_ORIGINS : [home_url()];
    $origins = apply_filters('wpsh_allowed_origins', $origins);
    return array_values(array_filter($origins, function ($o) {
        return is_string($o) && $o !== '' && $o !== '*';
    }));
}

// 1. Restrict CORS to allowed origins only
add_filter('allowed_http_origins', function ($origins) {
    return array_merge((array) $origins, wpsh_allowed_origins());
});

add_action('rest_api_init', function () {
    remove_filter('rest_pre_serve_request', 'rest_send_cors_headers');
    add_filter('rest_pre_serve_request', function ($value) {
        $origin  = get_http_origin();
        $allowed = wpsh_allowed_origins();
        if ($origin && $origin !== '*' && in_array($origin, $allowed, true)) {
            header('Access-Control-Allow-Origin: ' . esc_url_raw($origin));
            header('Access-Control-Allow-Credentials: true');
            header('Access-Control-Allow-Methods: OPTIONS, GET, POST, PUT, PATCH, DELETE');
            header('Access-Control-Allow-Headers: Authorization, X-WP-Nonce, Content-Disposition, Content-MD5, Content-Type');
            header('Access-Control-Expose-Headers: X-WP-Total, X-WP-TotalPages, Link');
        }
        // On a non-allowed origin, emit NO Access-Control-Allow-Origin header.
        return $value;
    });
}, 15);

// 2. Disable xmlrpc.php entirely
add_filter('xmlrpc_enabled', '__return_false');
add_filter('xmlrpc_methods', function () { return []; });

// 3. Block user enumeration via REST API (filterable)
add_filter('rest_endpoints', function ($endpoints) {
    if (!apply_filters('wpsh_disable_users_endpoint', true)) {
        return $endpoints;
    }
    if (isset($endpoints['/wp/v2/users'])) {
        unset($endpoints['/wp/v2/users']);
    }
    if (isset($endpoints['/wp/v2/users/(?P<id>[\d]+)'])) {
        unset($endpoints['/wp/v2/users/(?P<id>[\d]+)']);
    }
    return $endpoints;
});

// Block ?author=N enumeration by redirecting author archives (filterable; off-by-default for multi-author sites)
add_action('template_redirect', function () {
    if (apply_filters('wpsh_block_author_archives', true) && is_author()) {
        wp_redirect(home_url(), 301);
        exit;
    }
});

// 4. Remove WordPress version from HTML
remove_action('wp_head', 'wp_generator');
add_filter('the_generator', '__return_empty_string');

// 5. Remove PHP version header
add_action('init', function () {
    if (function_exists('header_remove')) {
        header_remove('X-Powered-By');
    }
});

// 6. Add security headers (Permissions-Policy is filterable)
add_action('send_headers', function () {
    if (!is_admin()) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        $pp = apply_filters('wpsh_permissions_policy', 'camera=(), microphone=(), geolocation=(self)');
        if (is_string($pp) && $pp !== '') {
            header('Permissions-Policy: ' . $pp);
        }
    }
});

// 7. Remove Divi theme generator meta tag (Divi-specific; harmless no-op on other themes)
add_action('after_setup_theme', function () {
    remove_action('wp_head', 'et_add_theme_info');
}, 20);

// 8. Optionally strip any remaining generator meta tags via output buffer.
// Off by default: the targeted filters in section 4 already cover the WP generator,
// and a full-page output buffer adds per-request cost and can interfere with streaming.
add_action('template_redirect', function () {
    if (!apply_filters('wpsh_strip_generator_buffer', false)) {
        return;
    }
    ob_start(function ($html) {
        return preg_replace('/<meta[^>]*name=["\x27]generator["\x27][^>]*\/?>\s*/i', '', $html);
    });
}, 0);
