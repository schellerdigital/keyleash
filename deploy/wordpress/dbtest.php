<?php
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Christian Scheller · keyleash
// Prüft die Anmeldung per Kurzzeit-Zertifikat genau so, wie db.php sie macht.
// Checks the short-lived certificate sign-in exactly the way db.php does it.
//   php dbtest.php TLS_DIR DB_USER DB_HOST[:PORT] DB_NAME [SERVER_CA]
if ( $argc < 5 ) { fwrite( STDERR, "usage: dbtest.php TLS_DIR USER HOST[:PORT] DBNAME [SERVER_CA]\n" ); exit( 2 ); }
list( , $tls, $user, $hostport, $db ) = $argv;
$ca = $argv[5] ?? '';
$host = $hostport; $port = 3306;
if ( preg_match( '/^\[?([^\]]+?)\]?:(\d+)$/', $hostport, $m ) ) { $host = $m[1]; $port = (int) $m[2]; }
if ( 'localhost' === $host ) { $host = '127.0.0.1'; }
clearstatcache( true );
$gen = @readlink( $tls . '/current' );
$dir = $tls . '/' . ( $gen ? basename( $gen ) : 'current' ) . '/';
if ( ! is_readable( $dir . 'key.pem' ) ) { echo "FAIL key.pem not readable: {$dir}key.pem\n"; exit( 1 ); }
mysqli_report( MYSQLI_REPORT_OFF );
$dbh = mysqli_init();
mysqli_ssl_set( $dbh, $dir . 'key.pem', $dir . 'cert.pem', $ca ? $ca : null, null, null );
$flags = MYSQLI_CLIENT_SSL | ( $ca ? 0 : MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT );
if ( ! @mysqli_real_connect( $dbh, $host, $user, '', $db, $port, null, $flags ) ) { echo 'FAIL ' . mysqli_connect_error() . "\n"; exit( 1 ); }
$r = mysqli_query( $dbh, "SHOW STATUS LIKE 'Ssl_cipher'" );
$row = $r ? mysqli_fetch_row( $r ) : array( '', '?' );
echo "OK tls={$row[1]} user=" . mysqli_fetch_row( mysqli_query( $dbh, 'SELECT CURRENT_USER()' ) )[0] . "\n";
