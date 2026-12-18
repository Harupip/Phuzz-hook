<?php
/** Local test-site setup: exercise CMB2's normal field registration path. */
if ( getenv( 'WP_TARGET_PLUGIN' ) !== 'cmb2' ) {
    return;
}
add_action( 'cmb2_init', function () {
    $box = new_cmb2_box( array(
        'id'           => 'hookphuzz_cmb2_oembed',
        'title'        => 'HookPhuzz oEmbed',
        'object_types' => array( 'post' ),
    ) );
    $box->add_field( array(
        'id'   => 'hookphuzz_oembed',
        'name' => 'oEmbed URL',
        'type' => 'oembed',
    ) );
} );
