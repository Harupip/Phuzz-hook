<?php
// Run inside the WordPress container: php check-cmb2-setup.php
require '/var/www/html/wp-load.php';

// Installing CMB2 alone must not be mistaken for an initialized oEmbed target.
foreach ( array( 'wp_ajax_cmb2_oembed_handler', 'wp_ajax_nopriv_cmb2_oembed_handler' ) as $hook ) {
    if ( ! has_action( $hook ) ) {
        fwrite( STDERR, "MISSING: $hook\n" );
        exit( 1 );
    }
}
echo "PASS: both CMB2 oEmbed AJAX hooks registered\n";
